"""Clean fixture: no classical crypto APIs.

Future note (comment only — not an API call):
# NIST PQC placeholder: ML-KEM-768 would be used here someday.
"""


def greet(name: str) -> str:
    return f"hello, {name}"


if __name__ == "__main__":
    print(greet("world"))
