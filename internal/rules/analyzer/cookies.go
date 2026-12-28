package analyzer

import (
	"context"
	"fmt"

	"nyx/internal/analyze"
	"nyx/internal/httpparse"
	"nyx/internal/obs"
)

type Cookies struct{}

func (Cookies) Name() string                     { return "cookies" }
func (Cookies) Needs() []string                  { return []string{"http"} }
func (Cookies) RuleSetVersion() int              { return 1 }
func (Cookies) Determinism() analyze.Determinism { return analyze.Guaranteed }

func (Cookies) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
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
		for i, c := range resp.Cookies {
			key := map[string]any{"cookie": c.Name, "path": c.Path}
			value := map[string]any{
				"secure":    c.Secure,
				"http_only": c.HttpOnly,
				"same_site": c.SameSite,
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.cookie.flags", req.Subject, req.Identity, key),
				Rule:        "web.cookie.flags",
				RuleVersion: 1,
				Subject:     req.Subject,
				Identity:    req.Identity,
				Key:         key,
				Value:       value,
				Evidence:    []obs.Evidence{{Artifact: "sha256:" + req.Artifact, Locator: fmt.Sprintf("header:set-cookie[%d]", i)}},
				Trust:       "target-derived",
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
