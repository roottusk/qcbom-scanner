package gocrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

// Intentional classical ECDSA usage for detector fixtures.

func makeECDSAKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
