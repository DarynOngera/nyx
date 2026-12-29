package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"nyx/internal/analyze"
	"nyx/internal/obs"
)

const maxTestSSLArtifact = 16 << 20

type TestSSL struct{}

func (TestSSL) Name() string                     { return "testssl_facts" }
func (TestSSL) Needs() []string                  { return []string{"testssl"} }
func (TestSSL) RuleSetVersion() int              { return 1 }
func (TestSSL) Determinism() analyze.Determinism { return analyze.BestEffort }

type testSSLFinding struct {
	ID      string `json:"id"`
	Finding string `json:"finding"`
}

type testSSLResult struct {
	Service        string           `json:"service"`
	Protocols      []testSSLFinding `json:"protocols"`
	Ciphers        []testSSLFinding `json:"ciphers"`
	ServerDefaults []testSSLFinding `json:"serverDefaults"`
}

type testSSLDoc struct {
	ScanResult []testSSLResult `json:"scanResult"`
}

var testSSLProtocols = map[string]bool{
	"SSLv2": true, "SSLv3": true, "TLS1": true, "TLS1_1": true, "TLS1_2": true, "TLS1_3": true,
}

// Only factual certificate fields are retained. Trust/expiration verdict fields
// and vulnerability findings are deliberately excluded.
var testSSLCertFacts = map[string]bool{
	"cert_keySize":            true,
	"cert_signatureAlgorithm": true,
	"cert_notBefore":          true,
	"cert_notAfter":           true,
	"cert_caIssuers":          true,
	"cert_serialNumber":       true,
	"cert_keyUsage":           true,
	"cert_extKeyUsage":        true,
}

func (TestSSL) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	rec := in.Records()["testssl"]
	if rec == nil {
		return nil
	}
	for _, sha := range rec.Artifacts {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := in.Read(sha)
		if err != nil {
			return fmt.Errorf("testssl_facts: read artifact: %w", err)
		}
		if len(data) > maxTestSSLArtifact {
			return fmt.Errorf("testssl_facts: artifact exceeds %d bytes", maxTestSSLArtifact)
		}
		var doc testSSLDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("testssl_facts: invalid JSON")
		}
		if len(doc.ScanResult) == 0 {
			return fmt.Errorf("testssl_facts: no scanResult")
		}
		res := doc.ScanResult[0]
		value := map[string]any{}
		if s := boundedFact(res.Service, 64); s != "" {
			value["service"] = s
		}
		protocols := map[string]bool{}
		for _, p := range res.Protocols {
			if len(protocols) >= 16 {
				break
			}
			id := boundedFact(p.ID, 64)
			if !testSSLProtocols[id] {
				continue
			}
			f := strings.ToLower(strings.TrimSpace(p.Finding))
			if f == "offered" ||
				strings.HasPrefix(f, "offered,") ||
				strings.HasPrefix(f, "offered ") ||
				strings.HasPrefix(f, "supported but couldn't detect a cipher") {
				protocols[id] = true
			}
		}
		if len(protocols) > 0 {
			list := make([]string, 0, len(protocols))
			for id := range protocols {
				list = append(list, id)
			}
			sort.Strings(list)
			value["protocols_offered"] = list
		}
		ciphers := map[string]bool{}
		for _, c := range res.Ciphers {
			if len(ciphers) >= 256 {
				break
			}
			id := boundedFact(c.ID, 128)
			if id == "" {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(c.Finding), "offered") {
				ciphers[id] = true
			}
		}
		if len(ciphers) > 0 {
			list := make([]string, 0, len(ciphers))
			for id := range ciphers {
				list = append(list, id)
			}
			sort.Strings(list)
			value["ciphers_offered"] = list
		}
		cert := map[string]any{}
		for _, f := range res.ServerDefaults {
			if len(cert) >= len(testSSLCertFacts) {
				break
			}
			if !testSSLCertFacts[f.ID] {
				continue
			}
			if _, exists := cert[f.ID]; exists {
				continue
			}
			if v := boundedFact(f.Finding, 512); v != "" {
				cert[f.ID] = v
			}
		}
		if len(cert) > 0 {
			value["certificate"] = cert
		}
		if len(value) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := emit(obs.Observation{
			ID:          obs.ComputeID("web.testssl.tls", "/", "anonymous", nil),
			Rule:        "web.testssl.tls",
			RuleVersion: 1,
			Subject:     "/",
			Identity:    "anonymous",
			Value:       value,
			Evidence: []obs.Evidence{{
				Artifact: "sha256:" + sha,
				Locator:  "json:scanResult[0]",
			}},
			Trust: "target-derived",
		}); err != nil {
			return err
		}
	}
	return nil
}
