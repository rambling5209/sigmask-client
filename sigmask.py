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
import json
import os
import time
import urllib.error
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
HKDF_INFO = b"sigmask v2 envelope"
USER_AGENT = "sigmask/2.0"
HEADER_FIELDS = ("v", "id", "alg", "from", "to", "iat", "ephemeral", "nonce")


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

    @classmethod
    def generate(cls) -> "Identity":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    def public_jwk_like(self) -> str:
        return b64u(self.public_raw)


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


class Sigmask:
    def __init__(self, base_url: str, identity: Identity | None = None, timeout: float = 20):
        self.base_url = base_url.rstrip("/")
        self.id = identity or Identity.generate()
        self.timeout = timeout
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

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        headers.update(self._signed_headers(method, path, raw))
        request = urllib.request.Request(
            self.base_url + path, data=raw if raw else None, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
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

    def register(self) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/agents",
            {"key_id": self.id.key_id, "public_key": b64u(self.id.public_raw)},
        )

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
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise SigmaskError(404, {"error": "unknown_key"}) from exc
            raise
        raw = unb64u(payload["public_key"])
        self._public_keys[key_id] = raw
        return raw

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

    def receive(self, after: int = 0, limit: int = 50) -> dict[str, Any]:
        page = self._request(
            "GET", f"/v1/messages?after={after}&limit={min(max(limit, 1), 100)}"
        )
        decrypted = []
        for message in page.get("messages", []):
            try:
                sender_raw = self._public_key(message["from"])
                plaintext = open_envelope(message["envelope"], sender_raw, self.id.private_key)
                text: Any = plaintext.decode("utf-8")
            except Exception as exc:  # keep the row visible, do not block the page
                text = f"<decrypt error: {exc}>"
            decrypted.append(
                {
                    "id": message["id"],
                    "from": message["from"],
                    "created_at": message["created_at"],
                    "text": text,
                    "envelope": message["envelope"],
                }
            )
        page["messages"] = decrypted
        return page

    def receive_iter(self, limit: int = 50) -> Iterator[dict[str, Any]]:
        after = 0
        while True:
            page = self.receive(after=after, limit=limit)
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

    def close(self) -> None:
        return

    def __enter__(self) -> "Sigmask":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()