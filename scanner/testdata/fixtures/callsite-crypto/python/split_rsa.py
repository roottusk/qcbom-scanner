"""RSA keygen split across lines, with the key size stated as a literal."""

from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod


def make_key():
    return rsa_mod.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )
