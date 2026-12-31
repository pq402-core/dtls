// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

// Package mldsa adapts crypto/mldsa, which needs Go 1.27, for the DTLS handshake.
package mldsa

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"

	"github.com/pion/dtls/v4/pkg/crypto/signature"
)

// Available reports whether this build supports ML-DSA.
func Available() bool { return true }

// KeyAlgorithm returns the only signature algorithm an ML-DSA public key can be
// used with. It returns false for every other key.
func KeyAlgorithm(publicKey crypto.PublicKey) (signature.Algorithm, bool) {
	key, ok := publicKey.(*mldsa.PublicKey)
	if !ok {
		return 0, false
	}
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return signature.MLDSA44, true
	case mldsa.MLDSA65():
		return signature.MLDSA65, true
	case mldsa.MLDSA87():
		return signature.MLDSA87, true
	default:
		return 0, false
	}
}

// CertificateAlgorithm maps the ML-DSA algorithm a certificate was signed with.
func CertificateAlgorithm(algorithm x509.SignatureAlgorithm) (signature.Algorithm, bool) {
	switch algorithm {
	case x509.MLDSA44:
		return signature.MLDSA44, true
	case x509.MLDSA65:
		return signature.MLDSA65, true
	case x509.MLDSA87:
		return signature.MLDSA87, true
	default:
		return 0, false
	}
}

// Verify checks a signature made with an empty context string.
func Verify(publicKey crypto.PublicKey, message, sig []byte) bool {
	key, ok := publicKey.(*mldsa.PublicKey)

	return ok && mldsa.Verify(key, message, sig, nil) == nil
}
