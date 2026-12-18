"""Assinatura e verificação de pedidos HMAC entre serviços (P2)."""
import hashlib
import hmac
import json
import secrets
import threading
import time
from urllib.parse import urlsplit

MAX_SKEW = 30  # segundos de tolerância no timestamp


# ---------- chaves ----------

def derive_key(master: bytes, sender: str, receiver: str) -> bytes:
    """Chave da ligação emissor -> recetor. Só o gerador de chaves conhece a mestra."""
    return hmac.new(master, f"{sender}|{receiver}".encode(), hashlib.sha256).digest()


def load_keyring(path: str) -> dict:
    """
    Lê /etc/ssle/keys.json:
    {"id": "<service_id>",
     "send": {"<recetor>": "<hex>"},   # chaves para assinar o que EU envio
     "recv": {"<emissor>": "<hex>"}}   # chaves para verificar o que RECEBO
    """
    with open(path) as f:
        raw = json.load(f)
    return {
        "id": raw["id"],
        "send": {k: bytes.fromhex(v) for k, v in raw.get("send", {}).items()},
        "recv": {k: bytes.fromhex(v) for k, v in raw.get("recv", {}).items()},
    }


# ---------- assinatura ----------

def _canonical(method, path, ts, nonce, body: bytes) -> bytes:
    return "\n".join([
        method.upper(), path, str(ts), nonce, hashlib.sha256(body).hexdigest()
    ]).encode()


def sign(key: bytes, method, path, body: bytes, ts, nonce) -> str:
    return hmac.new(key, _canonical(method, path, ts, nonce, body), hashlib.sha256).hexdigest()


def make_headers(sender_id, key, method, path, body: bytes = b"", ts=None, nonce=None) -> dict:
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_hex(16)
    return {
        "X-Service-Id": sender_id,
        "X-Timestamp": str(ts),
        "X-Nonce": nonce,
        "X-Signature": sign(key, method, path, body, ts, nonce),
    }


def signed_request(method, url, sender_id, key, payload=None, timeout=5):
    """Cliente: serializa o JSON UMA vez e assina exatamente esses bytes."""
    import requests  # import local: os testes não precisam de rede
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else b""
    parts = urlsplit(url)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = make_headers(sender_id, key, method, path, body)
    if body:
        headers["Content-Type"] = "application/json"
    return requests.request(method, url, data=body or None, headers=headers, timeout=timeout)


# ---------- verificação ----------

class Verifier:
    """Recetor. Ordem: identidade -> assinatura -> timestamp -> nonce."""

    def __init__(self, keys_by_sender: dict, max_skew=MAX_SKEW, now=time.time):
        self.keys = keys_by_sender
        self.max_skew = max_skew
        self.now = now
        self._seen = {}              # (emissor, nonce) -> instante de expiração
        self._lock = threading.Lock()  # o Flask corre com threaded=True

    def verify(self, method, path, body: bytes, headers):
        """Devolve (True, emissor) ou (False, motivo)."""
        sid = headers.get("X-Service-Id")
        ts = headers.get("X-Timestamp")
        nonce = headers.get("X-Nonce")
        sig = headers.get("X-Signature")
        if not (sid and ts and nonce and sig):
            return False, "missing_headers"

        key = self.keys.get(sid)
        if key is None:
            return False, "unknown_identity"
        try:
            ts_i = int(ts)
        except ValueError:
            return False, "bad_timestamp"

        expected = sign(key, method, path, body, ts_i, nonce)
        if not hmac.compare_digest(expected, sig):
            return False, "bad_signature"

        now = self.now()
        if abs(now - ts_i) > self.max_skew:
            return False, "stale_timestamp"

        # o nonce só é guardado depois de a assinatura ser válida:
        # um atacante sem chave não consegue encher a cache
        with self._lock:
            self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
            if (sid, nonce) in self._seen:
                return False, "replay"
            self._seen[(sid, nonce)] = now + 2 * self.max_skew
        return True, sid

# ---------- helper (AUTH_MODE=off) ----------
import os

REGISTRY_ID = os.environ.get("REGISTRY_ID", "registry-pt-aveiro-dc1-r01-n01")
_RING = None


def auth_on() -> bool:
    return os.environ.get("AUTH_MODE", "off") == "on"


def _ring():
    global _RING
    if _RING is None:
        _RING = load_keyring(os.environ.get("KEYS_PATH", "/etc/ssle/keys.json"))
    return _RING


def signed_post(url, payload, receiver, timeout=5):
    """POST JSON; assinado se AUTH_MODE=on, normal se off."""
    import requests
    if not auth_on():
        return requests.post(url, json=payload, timeout=timeout)
    ring = _ring()
    return signed_request("POST", url, ring["id"], ring["send"][receiver], payload, timeout)
