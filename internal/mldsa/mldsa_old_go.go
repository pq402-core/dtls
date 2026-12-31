// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !go1.27

// Package mldsa adapts crypto/mldsa, which needs Go 1.27, for the DTLS handshake.
package mldsa

import (
	"crypto"
	"crypto/x509"

	"github.com/pion/dtls/v4/pkg/crypto/signature"
)

func Available() bool { return false }

func KeyAlgorithm(crypto.PublicKey) (signature.Algorithm, bool) { return 0, false }

func CertificateAlgorithm(x509.SignatureAlgorithm) (signature.Algorithm, bool) { return 0, false }

func Verify(crypto.PublicKey, []byte, []byte) bool { return false }
