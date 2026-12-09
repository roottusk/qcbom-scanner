package gocrypto

import (
	"crypto/rand"
	"crypto/rsa"
)

// Intentional classical RSA usage for detector fixtures.

func makeRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
