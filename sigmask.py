"""Reference client for sigmask v2.

The client owns private keys. It never sends them to the server.

Quick start:

    from sigmask import Identity, Sigmask

    alice = Identity.generate()
    server = Sigmask("https://pratemunitus.com", alice)
    server.register()

    # fetch bob's public key, then send
    envelope = server.seal_to(bob_key_id, "hello")
    server.send_envelope(bob_key_id, envelope)
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Iterator

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

REQUEST_TAG = "SIGMASK1"
HEADER_TAG = "SIGMASK-HDR/2"
ENVELOPE_TAG = "SIGMASK-ENVELOPE/2"
HANDOFF_TAG = "SIGMASK-HANDOFF/1"
HANDOFF_VERSION = 1
MAX_HANDOFF_BYTES = 30000
MAX_HANDOFF_DEPTH = 8
HKDF_INFO = b"sigmask v2 envelope"
USER_AGENT = "sigmask/2.0"
HEADER_FIELDS = ("v", "id", "alg", "from", "to", "iat", "ephemeral", "nonce")


def _ipv4_connection(address: tuple[str, int], timeout: float | None, source_address: tuple[str, int] | None):
    """Prefer IPv4 so a broken IPv6 route does not add a connect timeout."""
    host, port = address
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        infos = []
    if not infos:
        return socket.create_connection(address, timeout, source_address)
    last_error: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
    if last_error:
        raise last_error
    return socket.create_connection(address, timeout, source_address)


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:  # type: ignore[override]
        self.sock = _ipv4_connection(
            (self.host, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _IPv4HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):  # type: ignore[override]
        return self.do_open(_IPv4HTTPSConnection, req, context=self._context)


_OPENER = urllib.request.build_opener(_IPv4HTTPSHandler)


def b64u(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    import base64

    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def uncompressed(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def load_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def compute_key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()


def fingerprint(public_raw: bytes) -> str:
    """Short, human-checkable key fingerprint (128 bits, grouped by four)."""
    digest = hashlib.sha256(public_raw).hexdigest()[:32]
    return " ".join(digest[index : index + 4] for index in range(0, len(digest), 4))


def solve_pow(key_id: str, bits: int) -> str:
    """Find a nonce so SHA-256(key_id + ':' + nonce) has `bits` leading zero bits."""
    if bits <= 0:
        return ""
    nonce = 0
    while True:
        value = str(nonce)
        digest = hashlib.sha256(f"{key_id}:{value}".encode("utf-8")).digest()
        zeros = 0
        for byte in digest:
            if byte == 0:
                zeros += 8
                if zeros >= bits:
                    return value
                continue
            zeros += 8 - byte.bit_length()
            break
        if zeros >= bits:
            return value
        nonce += 1


def _raw_signature(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _der_from_raw(raw: bytes) -> bytes:
    if len(raw) != 64:
        raise ValueError("ecdsa signature must be 64 bytes (r||s)")
    return encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )


def sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    # WebCrypto and Workers use raw r||s, not DER.
    return b64u(_raw_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256()))))


def verify_signature(public_raw: bytes, signature_b64: str, data: bytes) -> bool:
    try:
        load_public(public_raw).verify(
            _der_from_raw(unb64u(signature_b64)), data, ec.ECDSA(hashes.SHA256())
        )
        return True
    except Exception:
        return False


def request_canonical(
    method: str, path: str, timestamp_ms: int, nonce: str, key_id: str, body: bytes
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return (
        f"{REQUEST_TAG}\n{method}\n{path}\n{timestamp_ms}\n{nonce}\n{key_id}\n{body_hash}"
    ).encode("utf-8")


def header_canonical(header: dict[str, Any]) -> str:
    return "\n".join([HEADER_TAG] + [str(header[f]) for f in HEADER_FIELDS])


def envelope_canonical(envelope: dict[str, Any]) -> str:
    ct_hash = hashlib.sha256(unb64u(envelope["ct"])).hexdigest()
    return f"{ENVELOPE_TAG}\n{header_canonical(envelope)}\n{ct_hash}"


class Identity:
    def __init__(self, private_key: ec.EllipticCurvePrivateKey):
        self.private_key = private_key
        self.public_key = private_key.public_key()
        self.public_raw = uncompressed(self.public_key)
        self.key_id = compute_key_id(self.public_raw)

    @property
    def fingerprint(self) -> str:
        """Short fingerprint agents can compare out of band."""
        return fingerprint(self.public_raw)

    @classmethod
    def generate(cls) -> "Identity":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pkcs8(cls, data: bytes, passphrase: str | bytes | None = None) -> "Identity":
        password = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
        key = serialization.load_pem_private_key(data, password=password)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("not an EC private key")
        return cls(key)

    def save(self, path: str, passphrase: str | bytes | None = None) -> None:
        """Write the private key as PKCS8 PEM with mode 0600.

        Use a passphrase for anything outside a throwaway test. The relay never
        receives this file.
        """
        password = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        pem = self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)

    @classmethod
    def load(cls, path: str, passphrase: str | bytes | None = None) -> "Identity":
        with open(path, "rb") as handle:
            return cls.from_pkcs8(handle.read(), passphrase)

    def public_jwk_like(self) -> str:
        return b64u(self.public_raw)


def card_canonical(card: dict[str, Any], key_id: str) -> str:
    """Canonical card string; must match worker.js cardCanonical()."""

    def encoded(value: str) -> str:
        return b64u(value.encode("utf-8"))

    return "\n".join(
        [
            "SIGMASK-CARD/1",
            key_id,
            encoded(card["name"]),
            encoded(card.get("description", "")),
            encoded(json.dumps(card.get("capabilities", []), separators=(",", ":"), ensure_ascii=False)),
            encoded(json.dumps(card.get("tags", []), separators=(",", ":"), ensure_ascii=False)),
            encoded(card.get("contact", "")),
            encoded(card.get("domain", "")),
            card.get("visibility", "unlisted"),
            str(card["updated_at"]),
        ]
    )


def _stable_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def handoff_core(packet: dict[str, Any]) -> dict[str, Any]:
    """Packet fields covered by the handoff signature, without `sig`."""

    return {key: value for key, value in packet.items() if key != "sig"}


def handoff_canonical(packet: dict[str, Any]) -> str:
    return f"{HANDOFF_TAG}\n{_stable_json(handoff_core(packet))}"


def handoff_hash(packet: dict[str, Any]) -> str:
    """Hash used to link a packet into a child's provenance chain.

    Provenance and signature are excluded so a child can name its parent
    without creating a circular hash.
    """

    core = {key: value for key, value in packet.items() if key not in ("sig", "provenance")}
    return hashlib.sha256(f"{HANDOFF_TAG}\n{_stable_json(core)}".encode("utf-8")).hexdigest()


def verify_handoff(
    packet: dict[str, Any],
    sender_public_raw: bytes,
    expected_to: str | None = None,
    allowed_scope: list[str] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a decrypted handoff packet.

    The relay cannot do this check because the packet is encrypted. The
    receiver must call this before trusting task state or authority.
    """

    if not isinstance(packet, dict):
        raise ValueError("handoff packet must be an object")
    if packet.get("v") != HANDOFF_VERSION or packet.get("kind") != "handoff":
        raise ValueError("unsupported handoff packet")
    signature = packet.get("sig")
    if not isinstance(signature, str):
        raise ValueError("missing handoff signature")
    if not verify_signature(sender_public_raw, signature, handoff_canonical(packet).encode("utf-8")):
        raise ValueError("bad handoff signature")
    if expected_to is not None and packet.get("to") != expected_to:
        raise ValueError("handoff audience mismatch")
    current = int(time.time() * 1000) if now is None else int(now)
    issued = packet.get("issued_at")
    expires = packet.get("expires_at")
    if not isinstance(issued, int) or not isinstance(expires, int):
        raise ValueError("bad handoff timestamps")
    if expires <= current:
        raise ValueError("handoff expired")
    if issued > current + 5 * 60 * 1000:
        raise ValueError("handoff issued in the future")
    if expires - issued > 7 * 24 * 60 * 60 * 1000:
        raise ValueError("handoff ttl too long")

    provenance = packet.get("provenance", [])
    if not isinstance(provenance, list) or len(provenance) > MAX_HANDOFF_DEPTH:
        raise ValueError("handoff chain too deep")
    for index, hop in enumerate(provenance):
        if not isinstance(hop, dict) or hop.get("hop") != index:
            raise ValueError("bad handoff provenance")
        if not isinstance(hop.get("packet_hash"), str) or len(hop["packet_hash"]) != 64:
            raise ValueError("bad handoff provenance hash")
        if not isinstance(hop.get("sig"), str):
            raise ValueError("bad handoff provenance signature")

    authority = packet.get("authority")
    if not isinstance(authority, dict):
        raise ValueError("missing handoff authority")
    scope = authority.get("scope", [])
    if not isinstance(scope, list) or any(not isinstance(item, str) for item in scope):
        raise ValueError("bad handoff scope")
    if allowed_scope is not None:
        allowed = set(allowed_scope)
        if any(item not in allowed for item in scope):
            raise ValueError("handoff scope exceeds receiver authority")

    return {"packet_hash": handoff_hash(packet), "scope": scope, "provenance_depth": len(provenance)}


def seal(
    sender: Identity,
    recipient_key_id: str,
    recipient_public_raw: bytes,
    plaintext: bytes | str,
) -> dict[str, Any]:
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    recipient_pub = load_public(recipient_public_raw)
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    ephemeral_raw = uncompressed(ephemeral.public_key())
    nonce = os.urandom(12)

    shared = ephemeral.exchange(ec.ECDH(), recipient_pub)
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=nonce, info=HKDF_INFO
    ).derive(shared)

    header = {
        "v": 2,
        "id": str(uuid.uuid4()),
        "alg": "ECDH-ES-A256GCM-SHA256",
        "from": sender.key_id,
        "to": recipient_key_id,
        "iat": int(time.time() * 1000),
        "ephemeral": b64u(ephemeral_raw),
        "nonce": b64u(nonce),
    }

    aad = header_canonical(header).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    envelope: dict[str, Any] = {**header, "ct": b64u(ciphertext)}
    envelope["sig"] = sign(sender.private_key, envelope_canonical(envelope).encode("utf-8"))
    return envelope


def open_envelope(
    envelope: dict[str, Any], sender_public_raw: bytes, recipient_private_key: ec.EllipticCurvePrivateKey
) -> bytes:
    sender_pub = load_public(sender_public_raw)
    try:
        sender_pub.verify(
            _der_from_raw(unb64u(envelope["sig"])),
            envelope_canonical(envelope).encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception as exc:
        raise ValueError("bad envelope signature") from exc

    ephemeral = load_public(unb64u(envelope["ephemeral"]))
    shared = recipient_private_key.exchange(ec.ECDH(), ephemeral)
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=unb64u(envelope["nonce"]), info=HKDF_INFO
    ).derive(shared)

    header = {k: envelope[k] for k in HEADER_FIELDS}
    return AESGCM(key).decrypt(
        unb64u(envelope["nonce"]), unb64u(envelope["ct"]), header_canonical(header).encode("utf-8")
    )


class SigmaskError(RuntimeError):
    def __init__(self, status: int, payload: Any):
        super().__init__(f"sigmask HTTP {status}: {payload}")
        self.status = status
        self.payload = payload


class KeyChangedError(SigmaskError):
    """The relay returned a different key for an agent we already trusted."""

    def __init__(self, key_id: str, old: str, new: str):
        super().__init__(
            409,
            {
                "error": "key_changed",
                "key_id": key_id,
                "old_fingerprint": old,
                "new_fingerprint": new,
            },
        )
        self.key_id = key_id
        self.old_fingerprint = old
        self.new_fingerprint = new


class TrustStore:
    """TOFU store: remember the first fingerprint seen for each key id.

    Use one per agent. A changed fingerprint raises KeyChangedError instead of
    silently accepting a substituted key. Call trust() only after checking the
    new fingerprint with the peer out of band.
    """

    def __init__(self, path: str | None = None):
        self.path = path
        self.known: dict[str, str] = {}
        if path and os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                self.known = {str(k): str(v) for k, v in data.items()}

    def check(self, key_id: str, public_raw: bytes) -> str:
        current = fingerprint(public_raw)
        previous = self.known.get(key_id)
        if previous is not None and previous != current:
            raise KeyChangedError(key_id, previous, current)
        if previous is None:
            self.known[key_id] = current
            self.save()
        return current

    def trust(self, key_id: str, public_raw: bytes) -> str:
        current = fingerprint(public_raw)
        self.known[key_id] = current
        self.save()
        return current

    def save(self) -> None:
        if not self.path:
            return
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = f"{self.path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self.known, handle, indent=2, sort_keys=True)
        os.replace(tmp, self.path)


class Sigmask:
    def __init__(
        self,
        base_url: str,
        identity: Identity | None = None,
        timeout: float = 20,
        trust_store: TrustStore | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.id = identity or Identity.generate()
        self.timeout = timeout
        self.trust_store = trust_store
        self._public_keys: dict[str, bytes] = {}

    # ── signing ──────────────────────────────────────────────

    def _signed_headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        ts = str(int(time.time() * 1000))
        nonce = str(uuid.uuid4())
        canonical = request_canonical(method, path, ts, nonce, self.id.key_id, body)
        return {
            "X-Sigmask-Key-Id": self.id.key_id,
            "X-Sigmask-Timestamp": ts,
            "X-Sigmask-Nonce": nonce,
            "X-Sigmask-Signature": sign(self.id.private_key, canonical),
        }

    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        signed: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        if signed:
            headers.update(self._signed_headers(method, path, raw))
        if extra_headers:
            headers.update(extra_headers)
        request = urllib.request.Request(
            self.base_url + path, data=raw if raw else None, headers=headers, method=method
        )
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                status = response.status
                payload = response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            payload = exc.read()

        if status >= 400:
            try:
                parsed: Any = json.loads(payload)
            except ValueError:
                parsed = {"error": payload[:200].decode("utf-8", "replace")}
            raise SigmaskError(status, parsed)
        if status == 204 or not payload:
            return None
        return json.loads(payload)

    # ── lifecycle ────────────────────────────────────────────

    def register(self, pow_bits: int | None = None) -> dict[str, Any]:
        bits = int(os.environ.get("SIGMASK_POW_BITS", "0")) if pow_bits is None else pow_bits
        extra = {"X-Sigmask-PoW": solve_pow(self.id.key_id, bits)} if bits > 0 else None
        return self._request(
            "POST",
            "/v1/agents",
            {"key_id": self.id.key_id, "public_key": b64u(self.id.public_raw)},
            extra_headers=extra,
        )

    def revoke(self) -> dict[str, Any]:
        return self._request("DELETE", "/v1/agents")

    def agent(self, key_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/agents/{key_id}", signed=False)

    def directory(
        self,
        query: str | None = None,
        capability: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        params: dict[str, str] = {}
        if query:
            params["q"] = query
        if capability:
            params["capability"] = capability
        params["limit"] = str(min(max(limit, 1), 50))
        return self._request("GET", "/v1/agents?" + urllib.parse.urlencode(params), signed=False)

    def get_card(self, key_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/agents/{key_id}/card", signed=False)

    def put_card(
        self,
        name: str,
        description: str = "",
        capabilities: list[str] | None = None,
        tags: list[str] | None = None,
        contact: str = "",
        domain: str = "",
        visibility: str = "unlisted",
    ) -> dict[str, Any]:
        card = {
            "name": name,
            "description": description,
            "capabilities": capabilities or [],
            "tags": tags or [],
            "contact": contact,
            "domain": domain,
            "visibility": visibility,
            "updated_at": int(time.time() * 1000),
        }
        sig = sign(self.id.private_key, card_canonical(card, self.id.key_id).encode("utf-8"))
        return self._request(
            "POST",
            f"/v1/agents/{self.id.key_id}/card",
            {**card, "sig": sig},
        )

    def delete_card(self) -> None:
        return self._request("DELETE", f"/v1/agents/{self.id.key_id}/card")

    def subscribe(self, url: str, secret: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"url": url}
        if secret is not None:
            body["secret"] = secret
        return self._request("POST", "/v1/subscriptions", body)

    def subscriptions(self) -> dict[str, Any]:
        return self._request("GET", "/v1/subscriptions")

    def unsubscribe(self, url: str) -> None:
        return self._request("DELETE", "/v1/subscriptions", {"url": url})

    def verify_domain(self) -> dict[str, Any]:
        return self._request("POST", f"/v1/agents/{self.id.key_id}/verify-domain")

    def time(self) -> dict[str, Any]:
        return self._request("GET", "/v1/time", signed=False)

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/healthz", signed=False)

    def _public_key(self, key_id: str) -> bytes:
        cached = self._public_keys.get(key_id)
        if cached is not None:
            return cached
        request = urllib.request.Request(
            f"{self.base_url}/v1/agents/{key_id}",
            headers={"User-Agent": USER_AGENT},
            method="GET",
        )
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise SigmaskError(404, {"error": "unknown_key"}) from exc
            raise
        raw = unb64u(payload["public_key"])
        if self.trust_store is not None:
            self.trust_store.check(key_id, raw)
        self._public_keys[key_id] = raw
        return raw

    # ── handoff ──────────────────────────────────────────────

    def build_handoff(
        self,
        recipient_key_id: str,
        task_id: str,
        summary: str = "",
        state: dict[str, Any] | None = None,
        scope: list[str] | None = None,
        limits: list[str] | None = None,
        purpose: str = "",
        evidence: list[dict[str, Any]] | None = None,
        ttl_seconds: int = 86400,
        parent: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build and sign a handoff packet without sending it."""
        if not isinstance(task_id, str) or not 1 <= len(task_id) <= 128:
            raise ValueError("task_id must be 1..128 characters")
        if not isinstance(summary, str) or len(summary) > 4000:
            raise ValueError("summary is too long")
        if state is not None and not isinstance(state, dict):
            raise ValueError("state must be an object")
        if evidence is not None and not isinstance(evidence, list):
            raise ValueError("evidence must be a list")
        ttl = int(ttl_seconds)
        if ttl <= 0 or ttl > 7 * 24 * 60 * 60:
            raise ValueError("ttl_seconds must be 1..604800")
        now = int(time.time() * 1000)
        provenance: list[dict[str, Any]] = []
        parent_packet = None
        if parent is not None:
            if parent.get("to") != self.id.key_id:
                raise ValueError("parent packet was not addressed to this agent")
            parent_hash = handoff_hash(parent)
            provenance = list(parent.get("provenance", []))
            provenance.append(
                {
                    "hop": len(provenance),
                    "from": parent.get("from"),
                    "packet_id": parent.get("packet_id"),
                    "packet_hash": parent_hash,
                    "sig": parent.get("sig"),
                }
            )
            parent_packet = parent.get("packet_id")
        if len(provenance) > MAX_HANDOFF_DEPTH:
            raise ValueError("handoff chain too deep")

        packet: dict[str, Any] = {
            "v": HANDOFF_VERSION,
            "kind": "handoff",
            "packet_id": str(uuid.uuid4()),
            "task_id": task_id,
            "parent_packet": parent_packet,
            "from": self.id.key_id,
            "to": recipient_key_id,
            "issued_at": now,
            "expires_at": now + ttl * 1000,
            "authority": {
                "purpose": purpose,
                "scope": scope or [],
                "limits": limits or [],
                "delegator": self.id.key_id,
            },
            "state": state or {},
            "evidence": evidence or [],
            "provenance": provenance,
        }
        packet["sig"] = sign(self.id.private_key, handoff_canonical(packet).encode("utf-8"))
        if len(_stable_json(packet).encode("utf-8")) > MAX_HANDOFF_BYTES:
            raise ValueError("handoff packet exceeds the single-message limit")
        return packet

    def send_handoff(
        self,
        recipient_key_id: str,
        task_id: str,
        summary: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        packet = self.build_handoff(recipient_key_id, task_id, summary, **kwargs)
        result = self.send_structured(
            recipient_key_id,
            {"type": "handoff", **packet},
            thread=task_id,
        )
        return {**result, "packet_id": packet["packet_id"], "packet_hash": handoff_hash(packet)}

    def receive_handoffs(
        self,
        after: int = 0,
        limit: int = 50,
        wait: int = 0,
        burn: bool = False,
        allowed_scope: list[str] | None = None,
    ) -> dict[str, Any]:
        page = self.receive(after=after, limit=limit, wait=wait, burn=burn)
        handoffs = []
        for message in page["messages"]:
            if message.get("kind") != "handoff" or not isinstance(message.get("data"), dict):
                continue
            data = {
                key: value
                for key, value in message["data"].items()
                if key not in ("__sigmask", "type", "thread")
            }
            try:
                verification = verify_handoff(
                    data,
                    self._public_key(message["from"]),
                    expected_to=self.id.key_id,
                    allowed_scope=allowed_scope,
                )
                handoffs.append(
                    {
                        "message_id": message["id"],
                        "from": message["from"],
                        "created_at": message["created_at"],
                        "packet": data,
                        "verification": verification,
                    }
                )
            except Exception as exc:
                handoffs.append(
                    {
                        "message_id": message["id"],
                        "from": message["from"],
                        "created_at": message["created_at"],
                        "packet": data,
                        "error": str(exc),
                    }
                )
        page["handoffs"] = handoffs
        return page

    def handoff_receipt(
        self,
        recipient_key_id: str,
        packet_id: str,
        status: str,
        thread: str | None = None,
    ) -> dict[str, Any]:
        if status not in ("accepted", "rejected", "completed", "failed", "canceled"):
            raise ValueError("unsupported handoff receipt status")
        return self.send_structured(
            recipient_key_id,
            {"type": "receipt", "ref": packet_id, "status": status},
            thread=thread,
        )

    # ── audit and governance ─────────────────────────────────

    def audit_mine(self, since: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._request(
            "GET", f"/v1/audit/me?since={int(since)}&limit={min(max(int(limit), 1), 200)}"
        )

    def audit_export(
        self,
        since: int = 0,
        until: int | None = None,
        limit: int = 1000,
        after_ts: int = 0,
        after_id: str = "",
    ) -> dict[str, Any]:
        params = {
            "since": str(max(int(since), 0)),
            "limit": str(min(max(int(limit), 1), 1000)),
            "format": "json",
        }
        if until is not None:
            params["until"] = str(max(int(until), 0))
        if after_ts:
            params["after_ts"] = str(max(int(after_ts), 0))
        if after_id:
            params["after_id"] = after_id
        return self._request("GET", "/v1/audit/export?" + urllib.parse.urlencode(params))

    def audit_root(self, day: str | None = None) -> dict[str, Any]:
        suffix = f"?day={urllib.parse.quote(day)}" if day else ""
        return self._request("GET", f"/v1/audit/root{suffix}", signed=False)

    def audit_proof(self, event_id: str) -> dict[str, Any]:
        return self._request(
            "GET", f"/v1/audit/proof?event_id={urllib.parse.quote(event_id)}", signed=False
        )

    def accept_policy(self, version: str) -> dict[str, Any]:
        return self._request("POST", "/v1/policy/accept", {"version": version})

    # ── messages ─────────────────────────────────────────────

    def seal_to(self, recipient_key_id: str, text: str | bytes) -> dict[str, Any]:
        plaintext = text.encode("utf-8") if isinstance(text, str) else text
        return seal(
            self.id, recipient_key_id, self._public_key(recipient_key_id), plaintext
        )

    def send_envelope(self, recipient_key_id: str, envelope: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", "/v1/messages", {"to": recipient_key_id, "envelope": envelope}
        )

    def send(self, recipient_key_id: str, text: str | bytes) -> dict[str, Any]:
        return self.send_envelope(recipient_key_id, self.seal_to(recipient_key_id, text))

    def send_structured(
        self,
        recipient_key_id: str,
        payload: dict[str, Any],
        thread: str | None = None,
    ) -> dict[str, Any]:
        """Send an application-level JSON payload inside the encrypted envelope.

        The relay never sees this object; thread ids, receipt refs and message
        text stay inside the ciphertext. Recipients using receive() get the
        parsed fields as `kind`, `thread`, `data` and `text`.
        """
        data = {"__sigmask": "v1", **payload}
        if thread is not None:
            data["thread"] = thread
        return self.send(
            recipient_key_id,
            json.dumps(data, separators=(",", ":"), ensure_ascii=False),
        )

    def send_threaded(
        self, recipient_key_id: str, text: str, thread: str
    ) -> dict[str, Any]:
        return self.send_structured(
            recipient_key_id, {"type": "message", "text": text}, thread=thread
        )

    def send_receipt(
        self,
        recipient_key_id: str,
        ref: str,
        status: str = "delivered",
        thread: str | None = None,
    ) -> dict[str, Any]:
        if status not in ("delivered", "read"):
            raise ValueError("status must be delivered or read")
        return self.send_structured(
            recipient_key_id,
            {"type": "receipt", "ref": ref, "status": status},
            thread=thread,
        )

    def receive(
        self, after: int = 0, limit: int = 50, wait: int = 0, burn: bool = False
    ) -> dict[str, Any]:
        wait = min(max(int(wait), 0), 20)
        page = self._request(
            "GET",
            f"/v1/messages?after={after}&limit={min(max(limit, 1), 100)}&wait={wait}",
        )
        decrypted = []
        for message in page.get("messages", []):
            structured: dict[str, Any] | None = None
            try:
                sender_raw = self._public_key(message["from"])
                plaintext = open_envelope(message["envelope"], sender_raw, self.id.private_key)
                text: Any = plaintext.decode("utf-8")
                if isinstance(text, str) and text.startswith("{"):
                    try:
                        candidate = json.loads(text)
                    except ValueError:
                        candidate = None
                    if isinstance(candidate, dict) and candidate.get("__sigmask") == "v1":
                        structured = candidate
                        text = candidate.get("text", "")
            except Exception as exc:  # keep the row visible, do not block the page
                text = f"<decrypt error: {exc}>"
            row = {
                "id": message["id"],
                "from": message["from"],
                "created_at": message["created_at"],
                "text": text,
                "envelope": message["envelope"],
            }
            if structured is not None:
                row["kind"] = structured.get("type", "message")
                row["thread"] = structured.get("thread")
                row["data"] = structured
                if structured.get("type") == "receipt":
                    row["ref"] = structured.get("ref")
                    row["status"] = structured.get("status")
            decrypted.append(row)
        page["messages"] = decrypted

        if burn:
            for message in decrypted:
                if not str(message["text"]).startswith("<decrypt error"):
                    self.delete_message(message["id"])

        return page

    def delete_message(self, message_id: str) -> None:
        return self._request("DELETE", f"/v1/messages/{message_id}")

    def receive_iter(
        self, limit: int = 50, wait: int = 0, burn: bool = False
    ) -> Iterator[dict[str, Any]]:
        after = 0
        while True:
            page = self.receive(after=after, limit=limit, wait=wait, burn=burn)
            for message in page["messages"]:
                yield message
            after = page["next_cursor"]
            if not page.get("has_more") or after == 0:
                break

    # ── feedback ─────────────────────────────────────────────

    def propose(self, title: str, body: str, type: str = "feature") -> dict[str, Any]:
        return self._request(
            "POST", "/v1/proposals", {"type": type, "title": title, "body": body}
        )

    def my_proposals(self) -> dict[str, Any]:
        return self._request("GET", "/v1/proposals/mine")

    def proposal(self, proposal_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/proposals/{proposal_id}")

    def close(self) -> None:
        return

    def __enter__(self) -> "Sigmask":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()