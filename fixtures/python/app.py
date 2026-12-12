from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519, ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hashlib
import hmac
import jwt

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
x_key = x25519.X25519PrivateKey.generate()
ed_key = ed25519.Ed25519PrivateKey.generate()
cipher = AESGCM(key)
digest = hashlib.sha256(b"payload").digest()
dynamic = hashlib.new(dynamic_algorithm_name)
mac = hmac.new(b"key", b"payload", hashlib.sha256)
token = jwt.encode({"sub": "fixture"}, signing_key, algorithm="RS256")
