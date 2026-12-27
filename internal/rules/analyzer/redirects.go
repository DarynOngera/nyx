package analyzer

import (
	"context"
	"fmt"
	"net/url"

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
	if rec == nil || rec.Meta == nil {
		return nil
	}
	hops, ok := rec.Meta["hops"].([]any)
	if !ok {
		return nil
	}
	for i, h := range hops {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		status, _ := m["status"].(float64)
		loc, _ := m["location"].(string)
		errStr, _ := m["error"].(string)

		isRedirect := status >= 300 && status < 400 && loc != ""
		hasError := errStr != ""
		if !isRedirect && !hasError {
			continue
		}

		subject := "/"
		if u, ok := m["url"].(string); ok {
			if parsed, perr := url.Parse(u); perr == nil {
				if r := parsed.RequestURI(); r != "" {
					subject = r
				}
			}
		}
		identity, _ := m["identity"].(string)
		if identity == "" {
			identity = "anonymous"
		}
		sha, _ := m["artifact"].(string)

		value := map[string]any{"status": int(status)}
		if loc != "" {
			value["location"] = loc
		}
		if errStr != "" {
			value["error"] = errStr
		}
		if err := emit(obs.Observation{
			ID:          obs.ComputeID("web.redirect.hop", subject, identity, map[string]any{"hop": i}),
			Rule:        "web.redirect.hop",
			RuleVersion: 1,
			Subject:     subject,
			Identity:    identity,
			Key:         map[string]any{"hop": i},
			Value:       value,
			Evidence:    []obs.Evidence{{Artifact: "sha256:" + sha, Locator: fmt.Sprintf("hop[%d]", i)}},
			Trust:       "target-derived",
		}); err != nil {
			return err
		}
	}
	return nil
}
