// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

package dtls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mldsaCertificate(t *testing.T, parameters mldsa.Parameters) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := mldsa.GenerateKey(parameters)
	require.NoError(t, err)
	certificate, err := selfsign.WithDNS(key, "localhost")
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(certificate.Leaf)

	return certificate, pool
}

func TestMLDSAHandshake(t *testing.T) {
	defer test.TimeOut(30 * time.Second).Stop()

	for _, testCase := range []struct {
		parameters mldsa.Parameters
		scheme     tls.SignatureScheme
	}{
		{mldsa.MLDSA44(), tls.MLDSA44},
		{mldsa.MLDSA65(), tls.MLDSA65},
		{mldsa.MLDSA87(), tls.MLDSA87},
	} {
		t.Run(testCase.scheme.String(), func(t *testing.T) {
			serverCertificate, serverPool := mldsaCertificate(t, testCase.parameters)
			clientCertificate, clientPool := mldsaCertificate(t, testCase.parameters)
			client, server := handshakePair(t,
				[]ClientOption{
					WithCertificates(clientCertificate), WithRootCAs(serverPool), WithServerName("localhost"),
					WithSignatureSchemes(testCase.scheme),
				},
				[]ServerOption{
					WithCertificates(serverCertificate), WithClientCAs(clientPool), WithClientAuth(RequireAndVerifyClientCert),
					WithSignatureSchemes(testCase.scheme),
				},
			)
			for _, result := range []handshakeResult{client, server} {
				require.NoError(t, result.configErr)
				require.NoError(t, result.handshakeError)
			}

			clientState, ok := client.conn.ConnectionState()
			require.True(t, ok)
			assert.Equal(t, serverCertificate.Certificate, clientState.PeerCertificates)
			serverState, ok := server.conn.ConnectionState()
			require.True(t, ok)
			assert.Equal(t, clientCertificate.Certificate, serverState.PeerCertificates)
		})
	}
}

func TestMLDSADisabledByDefault(t *testing.T) {
	defer test.TimeOut(30 * time.Second).Stop()

	certificate, pool := mldsaCertificate(t, mldsa.MLDSA44())
	client, server := handshakePair(t,
		[]ClientOption{WithRootCAs(pool), WithServerName("localhost")},
		[]ServerOption{WithCertificates(certificate), WithSignatureSchemes(tls.MLDSA44)},
	)
	require.NoError(t, client.configErr)
	require.NoError(t, server.configErr)
	assert.ErrorIs(t, server.handshakeError, dtlserrors.ErrNoAvailableSignatureSchemes)
	assert.Error(t, client.handshakeError)
}

func TestMLDSARequiresDTLS13(t *testing.T) {
	defer test.TimeOut(30 * time.Second).Stop()

	certificate, pool := mldsaCertificate(t, mldsa.MLDSA44())
	client, server := handshakePair(t,
		[]ClientOption{
			WithRootCAs(pool), WithServerName("localhost"), WithMaxVersion(protocol.Version1_2),
			WithSignatureSchemes(tls.MLDSA44, tls.ECDSAWithP256AndSHA256),
		},
		[]ServerOption{
			WithCertificates(certificate), WithSignatureSchemes(tls.MLDSA44, tls.ECDSAWithP256AndSHA256),
		},
	)
	require.NoError(t, client.configErr)
	require.NoError(t, server.configErr)
	assert.Error(t, server.handshakeError)
	assert.Error(t, client.handshakeError)
}
