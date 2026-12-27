package analyzer

import (
	"context"
	"net/url"

	"nyx/internal/analyze"
	"nyx/internal/capture"
	"nyx/internal/httpparse"
	"nyx/internal/obs"
)

type Headers struct{}

func (Headers) Name() string                     { return "headers" }
func (Headers) Needs() []string                  { return []string{"http"} }
func (Headers) RuleSetVersion() int              { return 1 }
func (Headers) Determinism() analyze.Determinism { return analyze.Guaranteed }

var securityHeaders = []struct{ header, rule string }{
	{"Strict-Transport-Security", "web.header.hsts"},
	{"X-Content-Type-Options", "web.header.xcto"},
	{"X-Frame-Options", "web.header.xfo"},
	{"Content-Security-Policy", "web.header.csp"},
	{"Referrer-Policy", "web.header.referrer_policy"},
}

func (Headers) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	rec := in.Records()["http"]
	if rec == nil {
		return nil
	}
	for _, sha := range rec.Artifacts {
		data, err := in.Read(sha)
		if err != nil {
			continue
		}
		resp, err := httpparse.ParseResponse(data)
		if err != nil {
			continue
		}
		subject, identity := hopInfo(rec, sha)
		for _, h := range securityHeaders {
			vals := resp.Headers[h.header]
			present := len(vals) > 0
			val := ""
			if present {
				val = vals[0]
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID(h.rule, subject, identity, nil),
				Rule:        h.rule,
				RuleVersion: 1,
				Subject:     subject,
				Identity:    identity,
				Value:       map[string]any{"present": present, "value": val},
				Evidence:    []obs.Evidence{{Artifact: "sha256:" + sha, Locator: "header:" + h.header}},
				Trust:       "target-derived",
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// hopInfo returns the request URI and identity for the hop whose artifact is sha.
func hopInfo(rec *capture.Record, sha string) (subject, identity string) {
	subject, identity = "/", "anonymous"
	if rec == nil || rec.Meta == nil {
		return
	}
	hops, ok := rec.Meta["hops"].([]any)
	if !ok {
		return
	}
	for _, h := range hops {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if m["artifact"] != sha {
			continue
		}
		if u, ok := m["url"].(string); ok {
			if parsed, err := url.Parse(u); err == nil {
				if r := parsed.RequestURI(); r != "" {
					subject = r
				}
			}
		}
		if id, ok := m["identity"].(string); ok && id != "" {
			identity = id
		}
		return
	}
	return
}
