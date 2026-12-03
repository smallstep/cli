package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptoRand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/certificates/api"
	"github.com/smallstep/certificates/ca"
	"github.com/smallstep/cli-utils/command"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/pemutil"
)

type testPKI struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootPool *x509.CertPool
	rootFile string
}

func newTestPKI(t *testing.T, dir string) *testPKI {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	require.NoError(t, err)

	serial, err := cryptoRand.Int(cryptoRand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)

	now := time.Now().Add(-1 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptoRand.Reader, tmpl, tmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	rootFile := filepath.Join(dir, "root.crt")
	writeCertPEM(t, rootFile, rootCert)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	return &testPKI{
		rootCert: rootCert,
		rootKey:  rootKey,
		rootPool: pool,
		rootFile: rootFile,
	}
}

func (p *testPKI) issueLeaf(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	require.NoError(t, err)
	cert := p.signLeaf(t, cn, &key.PublicKey)
	return cert, key
}

func (p *testPKI) signLeaf(t *testing.T, cn string, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	serial, err := cryptoRand.Int(cryptoRand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)

	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(cryptoRand.Reader, tmpl, p.rootCert, pub, p.rootKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func writeCertPEM(t *testing.T, path string, certs ...*x509.Certificate) {
	t.Helper()
	var data []byte
	for _, c := range certs {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func writeECKeyPEM(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func newMockRenewCAServer(t *testing.T, pki *testPKI, cn string, renewCalls *atomic.Int32) *httptest.Server {
	t.Helper()
	srvCert, srvKey := pki.issueLeaf(t, "localhost")
	mux := http.NewServeMux()
	mux.HandleFunc("/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		renewCalls.Add(1)

		var clientLeaf *x509.Certificate
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			clientLeaf = r.TLS.PeerCertificates[0]
		} else if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
			rawTok := strings.TrimPrefix(authHdr, "Bearer ")
			tok, chains, err := jose.ParseX5cInsecure(rawTok, []*x509.Certificate{pki.rootCert})
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			if len(chains) == 0 || len(chains[0]) == 0 {
				http.Error(w, "missing x5c", http.StatusUnauthorized)
				return
			}
			var claims jose.Claims
			if err := tok.Claims(chains[0][0].PublicKey, &claims); err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			clientLeaf = chains[0][0]
		} else {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		renewed := pki.signLeaf(t, cn, clientLeaf.PublicKey)
		w.Header().Set("Content-Type", "application/json")
		resp := api.SignResponse{
			ServerPEM: api.Certificate{Certificate: renewed},
			CaPEM:     api.Certificate{Certificate: pki.rootCert},
			CertChainPEM: []api.Certificate{
				{Certificate: renewed},
				{Certificate: pki.rootCert},
			},
		}
		require.NoError(t, json.NewEncoder(w).Encode(resp))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCert.Raw, pki.rootCert.Raw},
			PrivateKey:  srvKey,
			Leaf:        srvCert,
		}},
		ClientCAs:  pki.rootPool,
		ClientAuth: tls.VerifyClientCertIfGiven,
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func setForceFlagForTest(t *testing.T) {
	t.Helper()
	app := cli.NewApp()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Bool("force", true, "")
	require.NoError(t, fs.Set("force", "true"))
	cliCtx := cli.NewContext(app, fs, nil)
	require.NoError(t, command.ActionFunc(func(*cli.Context) error { return nil })(cliCtx))
}

func setupTestRenewer(t *testing.T, pki *testPKI, certFile, outFile, keyFile string, mtls bool) (*renewer, *atomic.Int32) {
	t.Helper()
	var renewCalls atomic.Int32
	srv := newMockRenewCAServer(t, pki, "test.local", &renewCalls)

	initialCert, err := tlsLoadX509KeyPair("", certFile, keyFile, "")
	require.NoError(t, err)

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      pki.rootPool,
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{initialCert},
		},
	}
	t.Cleanup(tr.CloseIdleConnections)

	client, err := ca.NewClient(srv.URL, ca.WithTransport(tr))
	require.NoError(t, err)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	return &renewer{
		client:    client,
		transport: tr,
		key:       initialCert.PrivateKey,
		cert:      initialCert,
		caURL:     u,
		mtls:      mtls,
		reloadCert: func() (tls.Certificate, error) {
			return reloadKeyPairFromFiles(certFile, outFile, keyFile, "")
		},
	}, &renewCalls
}

func TestRenewer_RenewAndPrepareNext_ReloadsReplacedKeyPair(t *testing.T) {
	for _, tc := range []struct {
		name string
		mtls bool
	}{
		{name: "mTLS", mtls: true},
		{name: "token", mtls: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setForceFlagForTest(t)
			dir := t.TempDir()
			pki := newTestPKI(t, dir)

			cert1, key1 := pki.issueLeaf(t, "test.local")
			cert2, key2 := pki.issueLeaf(t, "test.local")

			certFile := filepath.Join(dir, "server.crt")
			keyFile := filepath.Join(dir, "server.key")
			writeCertPEM(t, certFile, cert1, pki.rootCert)
			writeECKeyPEM(t, keyFile, key1)

			r, _ := setupTestRenewer(t, pki, certFile, certFile, keyFile, tc.mtls)

			// Cycle 1: renews with key1 and leaves an idle keep-alive connection.
			_, err := r.RenewAndPrepareNext(certFile, 0, time.Minute)
			require.NoError(t, err)

			// External out-of-band keypair replacement while daemon stays alive.
			writeCertPEM(t, certFile, cert2, pki.rootCert)
			writeECKeyPEM(t, keyFile, key2)

			// Cycle 2: must reload key2/cert2 from disk, drop idle mTLS connection, and renew for key2.
			_, err = r.RenewAndPrepareNext(certFile, 0, time.Minute)
			require.NoError(t, err)

			chain, err := pemutil.ReadCertificateBundle(certFile)
			require.NoError(t, err)
			require.NotEmpty(t, chain)
			require.True(t, key2.PublicKey.Equal(chain[0].PublicKey), "renewed cert on disk must match replaced key2")
		})
	}
}

func TestRenewer_RenewAndPrepareNext_MismatchedOnDiskKeyPairSkipsRenewal(t *testing.T) {
	setForceFlagForTest(t)
	dir := t.TempDir()
	pki := newTestPKI(t, dir)

	cert1, key1 := pki.issueLeaf(t, "test.local")
	_, key2 := pki.issueLeaf(t, "test.local")

	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	writeCertPEM(t, certFile, cert1, pki.rootCert)
	writeECKeyPEM(t, keyFile, key1)

	r, renewCalls := setupTestRenewer(t, pki, certFile, certFile, keyFile, true)

	// Replace only the private key on disk without matching cert.
	writeECKeyPEM(t, keyFile, key2)

	next, err := r.RenewAndPrepareNext(certFile, 0, time.Minute)
	require.ErrorContains(t, err, "does not match")
	require.Equal(t, time.Minute, next)
	require.Zero(t, renewCalls.Load())

	chain, err := pemutil.ReadCertificateBundle(certFile)
	require.NoError(t, err)
	require.Equal(t, cert1.Raw, chain[0].Raw)
}

func TestRenewer_RenewAndPrepareNext_SeparateOutFileExternalReplacement(t *testing.T) {
	setForceFlagForTest(t)
	dir := t.TempDir()
	pki := newTestPKI(t, dir)

	cert1, key1 := pki.issueLeaf(t, "test.local")
	cert2, key2 := pki.issueLeaf(t, "test.local")

	certFile := filepath.Join(dir, "input.crt")
	outFile := filepath.Join(dir, "renewed.crt")
	keyFile := filepath.Join(dir, "server.key")
	writeCertPEM(t, certFile, cert1, pki.rootCert)
	writeECKeyPEM(t, keyFile, key1)

	r, _ := setupTestRenewer(t, pki, certFile, outFile, keyFile, true)

	// Cycle 1: writes renewed cert1 to outFile while certFile still holds initial cert1.
	_, err := r.RenewAndPrepareNext(outFile, 0, time.Minute)
	require.NoError(t, err)

	outChain1, err := pemutil.ReadCertificateBundle(outFile)
	require.NoError(t, err)
	require.True(t, key1.PublicKey.Equal(outChain1[0].PublicKey))

	// External replacement of input certFile + keyFile while stale outFile still holds cert1.
	writeCertPEM(t, certFile, cert2, pki.rootCert)
	writeECKeyPEM(t, keyFile, key2)

	// Cycle 2: falls back to certFile because outFile does not match key2, and writes renewed cert2 to outFile.
	_, err = r.RenewAndPrepareNext(outFile, 0, time.Minute)
	require.NoError(t, err)

	outChain2, err := pemutil.ReadCertificateBundle(outFile)
	require.NoError(t, err)
	require.True(t, key2.PublicKey.Equal(outChain2[0].PublicKey), "renewed outFile must match replaced key2")
}
