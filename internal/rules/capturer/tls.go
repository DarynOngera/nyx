package capturer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"nyx/internal/capture"
)

type TLS struct {
	Timeout time.Duration
	RootCAs *x509.CertPool
}

func (TLS) Name() string                     { return "tls" }
func (TLS) Needs() []string                  { return []string{"resolve"} }
func (TLS) Determinism() capture.Determinism { return capture.Guaranteed }

func (t TLS) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Origin == "" {
		return nil, fmt.Errorf("tls: no origin")
	}
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	timeout := t.Timeout
	if timeout == 0 {
		timeout = in.Timeout
	}
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	if in.Policy == nil {
		return nil, fmt.Errorf("tls: no policy")
	}
	d := in.Policy.Dialer()
	d.Timeout = timeout
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("tls: dial: %w", err)
	}

	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS10, // capture legacy servers
		ServerName:         u.Hostname(),
		InsecureSkipVerify: true, // we verify explicitly below
		NextProtos:         []string{"http/1.1"},
	}
	tc := tls.Client(conn, cfg)
	if herr := tc.HandshakeContext(ctx); herr != nil {
		cerr := conn.Close()
		b, merr := json.Marshal(map[string]any{"handshake_error": herr.Error()})
		if merr != nil {
			return nil, fmt.Errorf("tls: marshal handshake error: %w", merr)
		}
		sha, werr := in.Store.Write(b)
		if werr != nil {
			return nil, fmt.Errorf("tls: store handshake error: %w", werr)
		}
		if cerr != nil {
			return nil, fmt.Errorf("tls: close after handshake error: %w", cerr)
		}
		return &capture.Record{Stage: "tls", Artifacts: []string{sha}, Notes: "handshake failed"}, nil
	}

	st := tc.ConnectionState()
	closeErr := tc.Close()
	if closeErr != nil {
		return nil, fmt.Errorf("tls: close: %w", closeErr)
	}
	verified := false
	verificationError := ""
	info := map[string]any{
		"version":    tlsVersionName(st.Version),
		"cipher":     tls.CipherSuiteName(st.CipherSuite),
		"verified":   verified,
		"peer_count": len(st.PeerCertificates),
	}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, cert := range st.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		if _, verr := leaf.Verify(x509.VerifyOptions{
			DNSName:       u.Hostname(),
			Intermediates: intermediates,
			Roots:         t.RootCAs,
		}); verr != nil {
			verificationError = verr.Error()
		} else {
			verified = true
		}
		info["verified"] = verified
		info["subject"] = leaf.Subject.String()
		info["issuer"] = leaf.Issuer.String()
		info["not_before"] = leaf.NotBefore.UTC().Format(time.RFC3339)
		info["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		info["dns_names"] = leaf.DNSNames
		if verificationError != "" {
			info["verification_error"] = verificationError
		}
	}
	b, err := json.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("tls: marshal: %w", err)
	}
	sha, err := in.Store.Write(b)
	if err != nil {
		return nil, fmt.Errorf("tls: store: %w", err)
	}
	return &capture.Record{Stage: "tls", Artifacts: []string{sha}}, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}
