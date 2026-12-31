// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

package handshakecrypto_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlscrypto "github.com/pion/dtls/v4/internal/handshakecrypto"
	"github.com/pion/dtls/v4/pkg/crypto/hash"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/crypto/signature"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSACertificateVerify(t *testing.T) {
	message := []byte("transcript")
	for _, test := range []struct {
		parameters mldsa.Parameters
		algorithm  signature.Algorithm
		other      signature.Algorithm
	}{
		{mldsa.MLDSA44(), signature.MLDSA44, signature.MLDSA65},
		{mldsa.MLDSA65(), signature.MLDSA65, signature.MLDSA87},
		{mldsa.MLDSA87(), signature.MLDSA87, signature.MLDSA44},
	} {
		t.Run(test.parameters.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(test.parameters)
			require.NoError(t, err)
			certificate, err := selfsign.SelfSign(key)
			require.NoError(t, err)

			signed, err := dtlscrypto.GenerateCertificateVerify(message, key, hash.Intrinsic, test.algorithm)
			require.NoError(t, err)
			verify := func(message, signed []byte, algorithm signature.Algorithm, version protocol.Version) error {
				return dtlscrypto.VerifyCertificateVerify(message, hash.Intrinsic, algorithm, signed, certificate.Certificate, version)
			}
			assert.NoError(t, verify(message, signed, test.algorithm, protocol.Version1_3))
			assert.ErrorIs(t, verify([]byte("other"), signed, test.algorithm, protocol.Version1_3), dtlserrors.ErrKeySignatureMismatch)
			assert.ErrorIs(t, verify(message, signed[1:], test.algorithm, protocol.Version1_3), dtlserrors.ErrKeySignatureMismatch)
			assert.ErrorIs(t, verify(message, signed, test.other, protocol.Version1_3), dtlserrors.ErrInvalidSignatureAlgorithm)
			assert.ErrorIs(t, verify(message, signed, test.algorithm, protocol.Version1_2), dtlserrors.ErrInvalidSignatureAlgorithm)

			withContext, err := key.Sign(nil, message, &mldsa.Options{Context: "context"})
			require.NoError(t, err)
			assert.ErrorIs(t, verify(message, withContext, test.algorithm, protocol.Version1_3), dtlserrors.ErrKeySignatureMismatch)

			_, err = dtlscrypto.GenerateCertificateVerify(message, key, hash.Intrinsic, test.other)
			assert.ErrorIs(t, err, dtlserrors.ErrInvalidSignatureAlgorithm)
		})
	}
}

// The digests are of deterministic signatures made with the TypeScript signer in
// https://github.com/pq402/pq402, which doesn't use crypto/mldsa. The seed is 00..1f.
func TestMLDSACertificateVerifyVectors(t *testing.T) {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(i)
	}
	// RFC 8446 Section 4.4.3, with 32 bytes of 0x5a as the transcript hash.
	message := bytes.Repeat([]byte{0x20}, 64)
	message = append(message, "TLS 1.3, server CertificateVerify\x00"...)
	message = append(message, bytes.Repeat([]byte{0x5a}, 32)...)

	for _, test := range []struct {
		parameters mldsa.Parameters
		algorithm  signature.Algorithm
		digest     string
	}{
		{mldsa.MLDSA44(), signature.MLDSA44, "0db4235e10c8b7fa54987ed93e5cc5f8c4e9956f7abaa78e5cbc6f52d3f85699"},
		{mldsa.MLDSA65(), signature.MLDSA65, "8f1164d660a50337c0aa093d78eb73873f412c82805a4a1594263fceb94ceb1b"},
	} {
		t.Run(test.parameters.String(), func(t *testing.T) {
			key, err := mldsa.NewPrivateKey(test.parameters, seed)
			require.NoError(t, err)
			certificate, err := selfsign.SelfSign(key)
			require.NoError(t, err)
			signed, err := key.SignDeterministic(message, nil)
			require.NoError(t, err)
			digest := sha256.Sum256(signed)
			require.Equal(t, test.digest, hex.EncodeToString(digest[:]))

			assert.NoError(t, dtlscrypto.VerifyCertificateVerify(
				message, hash.Intrinsic, test.algorithm, signed, certificate.Certificate, protocol.Version1_3,
			))
		})
	}
}
