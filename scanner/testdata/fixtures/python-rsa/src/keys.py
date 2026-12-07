"""Intentional classical RSA usage for detector fixtures."""

from cryptography.hazmat.primitives.asymmetric import rsa
from Crypto.PublicKey import RSA


def make_rsa_key():
    # cryptography hazmat RSA keygen
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_pycrypto_key():
    return RSA.generate(2048)
