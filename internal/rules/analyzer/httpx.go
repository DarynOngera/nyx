package analyzer

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"nyx/internal/analyze"
	"nyx/internal/obs"
	"nyx/internal/toolout"
)

type HTTPX struct{}

func (HTTPX) Name() string                     { return "httpx_facts" }
func (HTTPX) Needs() []string                  { return []string{"httpx"} }
func (HTTPX) RuleSetVersion() int              { return 1 }
func (HTTPX) Determinism() analyze.Determinism { return analyze.BestEffort }

func (HTTPX) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	rec := in.Records()["httpx"]
	if rec == nil {
		return nil
	}
	for _, sha := range rec.Artifacts {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := in.Read(sha)
		if err != nil {
			return fmt.Errorf("httpx_facts: read artifact: %w", err)
		}
		rows, err := toolout.ParseHTTPX(data)
		if err != nil {
			return fmt.Errorf("httpx_facts: %w", err)
		}
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := httpXSubject(row)
			value := map[string]any{
				"status_code": row.StatusCode,
				"failed":      row.Failed,
			}
			if s := boundedFact(row.ContentType, 256); s != "" {
				value["content_type"] = s
			}
			if s := boundedFact(row.Title, 512); s != "" {
				value["title"] = s
			}
			if s := boundedFact(row.Webserver, 256); s != "" {
				value["webserver"] = s
			}
			if tech := boundedFacts(row.Tech, 64, 128); len(tech) > 0 {
				value["tech"] = tech
			}
			if row.Failed && row.Error != "" {
				value["error"] = boundedFact(row.Error, 512)
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.httpx.endpoint", subject, "anonymous", nil),
				Rule:        "web.httpx.endpoint",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("jsonl:%d", row.Line),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func httpXSubject(row toolout.HTTPXRow) string {
	for _, raw := range []string{row.URL, row.Input} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		if p := u.RequestURI(); p != "" {
			return p
		}
		return "/"
	}
	if strings.HasPrefix(row.Path, "/") {
		return row.Path
	}
	return "/"
}

func boundedFact(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) > max {
		s = s[:max]
		s = strings.ToValidUTF8(s, "")
	}
	return strings.TrimSpace(s)
}

func boundedFacts(in []string, maxCount, maxLen int) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxCount {
		in = in[:maxCount]
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s := boundedFact(v, maxLen); s != "" {
			out = append(out, s)
		}
	}
	return out
}
