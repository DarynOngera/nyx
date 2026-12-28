package capturer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	goodPool := x509.NewCertPool()
	goodPool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	return leafCert, goodPool, x509.NewCertPool()
}

func TestTLSCaptureVerifiesCertificateExplicitly(t *testing.T) {
	cert, goodPool, badPool := testCertificate(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	policy, err := netbound.NewPolicy([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pool *x509.CertPool
		want bool
	}{
		{name: "trusted", pool: goodPool, want: true},
		{name: "untrusted", pool: badPool, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := artifact.New(t.TempDir())
			rec, err := (TLS{Timeout: 2 * time.Second, RootCAs: tc.pool}).Capture(context.Background(), capture.Input{
				Target: target.Target{Kind: target.KindWeb, Name: "test", Origin: srv.URL},
				Scope:  &scope.Scope{AssessmentID: "t", AuthReference: "t", DataPolicy: scope.LocalOnly},
				Policy: policy,
				Store:  store,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(rec.Artifacts) != 1 {
				t.Fatalf("artifacts = %v", rec.Artifacts)
			}
			data, err := store.Read(rec.Artifacts[0])
			if err != nil {
				t.Fatal(err)
			}
			var info map[string]any
			if err := json.Unmarshal(data, &info); err != nil {
				t.Fatal(err)
			}
			if got, _ := info["verified"].(bool); got != tc.want {
				t.Fatalf("verified = %v, want %v; info=%s", info["verified"], tc.want, data)
			}
		})
	}
}
