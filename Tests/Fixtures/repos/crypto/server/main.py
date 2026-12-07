import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

digest = hashlib.md5(b"legacy").hexdigest()
aead = AESGCM(AESGCM.generate_key(bit_length=256))
