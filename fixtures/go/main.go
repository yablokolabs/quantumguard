package main

import (
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"

	"golang.org/x/crypto/curve25519"
)

func main() {
	rsa.GenerateKey(nil, 2048)
	ecdsa.GenerateKey(elliptic.P256(), nil)
	ed25519.GenerateKey(nil)
	ecdh.X25519()
	curve25519.X25519(nil, nil)
	aes.NewCipher(nil)
	sha256.New()
	_ = tls.Config{
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
	}
}
