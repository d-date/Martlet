package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
)

func main() {
	block, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(block)
	_ = gcm
	_ = hmac.New(sha256.New, nil)
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}
