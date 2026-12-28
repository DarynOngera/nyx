package analyzer

import (
	"context"
	"fmt"

	"nyx/internal/analyze"
	"nyx/internal/obs"
)

type Redirects struct{}

func (Redirects) Name() string                     { return "redirects" }
func (Redirects) Needs() []string                  { return []string{"http"} }
func (Redirects) RuleSetVersion() int              { return 1 }
func (Redirects) Determinism() analyze.Determinism { return analyze.Guaranteed }

func (Redirects) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	rec := in.Records()["http"]
	if rec == nil {
		return nil
	}
	for i, req := range requestRecords(rec) {
		isRedirect := req.Status >= 300 && req.Status < 400 && req.Location != ""
		hasError := req.Error != ""
		if !isRedirect && !hasError {
			continue
		}
		value := map[string]any{"status": req.Status}
		if req.Location != "" {
			value["location"] = req.Location
		}
		if req.Error != "" {
			value["error"] = req.Error
		}
		if err := emit(obs.Observation{
			ID:          obs.ComputeID("web.redirect.hop", req.Subject, req.Identity, map[string]any{"hop": i}),
			Rule:        "web.redirect.hop",
			RuleVersion: 1,
			Subject:     req.Subject,
			Identity:    req.Identity,
			Key:         map[string]any{"hop": i},
			Value:       value,
			Evidence:    []obs.Evidence{{Artifact: "sha256:" + req.Artifact, Locator: fmt.Sprintf("hop[%d]", i)}},
			Trust:       "target-derived",
		}); err != nil {
			return err
		}
	}
	return nil
}
