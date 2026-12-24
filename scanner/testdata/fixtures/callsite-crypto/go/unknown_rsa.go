package callsitefixture

import (
	"crypto/rand"
	"crypto/rsa"
)

func makeKey(bits int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, bits)
}
