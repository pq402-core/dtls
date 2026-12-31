// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package signaturehash

import (
	"crypto/tls"
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/internal/mldsa"
	"github.com/pion/dtls/v4/pkg/crypto/hash"
	"github.com/pion/dtls/v4/pkg/crypto/signature"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSASchemes(t *testing.T) {
	for _, algorithm := range []signature.Algorithm{signature.MLDSA44, signature.MLDSA65, signature.MLDSA87} {
		parsed, err := ParseSignatureSchemes([]tls.SignatureScheme{tls.SignatureScheme(algorithm)}, false)
		if !mldsa.Available() {
			assert.ErrorIs(t, err, dtlserrors.ErrInvalidSignatureAlgorithm)

			continue
		}
		require.NoError(t, err)
		expected := Algorithm{Hash: hash.Intrinsic, Signature: algorithm}
		require.Equal(t, []Algorithm{expected}, parsed)
		assert.Equal(t, []byte{byte(algorithm >> 8), byte(algorithm & 0xff)}, parsed[0].Marshal())
		assert.True(t, expected.validForVersion(protocol.Version1_3))
		assert.False(t, expected.validForVersion(protocol.Version1_2))
		assert.NotContains(t, Algorithms(), expected)
	}
}
