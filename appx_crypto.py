"""AppX URL-field decoder used by the authorized account extractor."""
import base64
import logging
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

LOGGER = logging.getLogger("appx_robust")
DEFAULT_KEY = b"638udh3829162018"
DEFAULT_IV = b"fedcba9876543210"

def decrypt_appx(value: str, key: bytes = DEFAULT_KEY, iv: bytes = DEFAULT_IV) -> str:
    if not value:
        return ""
    try:
        payload = str(value).split(":", 1)[0].strip()
        payload += "=" * (-len(payload) % 4)
        raw = base64.b64decode(payload, validate=False)
        if not raw or len(raw) % AES.block_size:
            return ""
        cipher = AES.new(key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(raw), AES.block_size).decode("utf-8")
    except Exception as exc:
        LOGGER.debug("AppX URL field decode failed: %s", exc)
        return ""

def decode_base64_safe(value: str) -> str:
    if not value:
        return ""
    try:
        text = str(value).strip()
        text += "=" * (-len(text) % 4)
        return base64.b64decode(text).decode("utf-8")
    except Exception:
        return ""
