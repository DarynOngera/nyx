package analyzer

import (
	"context"

	"nyx/internal/analyze"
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
	for _, req := range requestRecords(rec) {
		if req.Artifact == "" {
			continue
		}
		data, err := in.Read(req.Artifact)
		if err != nil {
			continue
		}
		resp, err := httpparse.ParseResponse(data)
		if err != nil {
			continue
		}
		for _, h := range securityHeaders {
			vals := resp.Headers[h.header]
			present := len(vals) > 0
			val := ""
			if present {
				val = vals[0]
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID(h.rule, req.Subject, req.Identity, nil),
				Rule:        h.rule,
				RuleVersion: 1,
				Subject:     req.Subject,
				Identity:    req.Identity,
				Value:       map[string]any{"present": present, "value": val},
				Evidence:    []obs.Evidence{{Artifact: "sha256:" + req.Artifact, Locator: "header:" + h.header}},
				Trust:       "target-derived",
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
