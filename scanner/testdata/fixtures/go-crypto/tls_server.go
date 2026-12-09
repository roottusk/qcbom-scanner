package gocrypto

import (
	"crypto/tls"
	"net"
)

// Intentional crypto/tls usage for detector fixtures.

func listenTLS(addr string, cert tls.Certificate) (net.Listener, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	return tls.Listen("tcp", addr, cfg)
}
