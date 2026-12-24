"""hashlib.new with the algorithm name only known at runtime."""

import hashlib


def digest(algorithm_name, data):
    return hashlib.new(algorithm_name, data).digest()
