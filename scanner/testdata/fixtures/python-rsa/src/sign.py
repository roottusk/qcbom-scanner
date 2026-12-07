"""JWT-style RSA signing patterns."""

from cryptography.hazmat.primitives.asymmetric import ec


def ecdsa_key():
    return ec.generate_private_key(ec.SECP256R1())
