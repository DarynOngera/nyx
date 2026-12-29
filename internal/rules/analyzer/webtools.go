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

func factPath(raw string) string {
	if raw == "" {
		return "/"
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		if p := u.RequestURI(); p != "" {
			return p
		}
		return "/"
	}
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	return "/"
}

func readAndParse[T any](in analyze.Artifacts, stage string, parse func([]byte) (T, error), visit func(T, string) error) error {
	rec := in.Records()[stage]
	if rec == nil {
		return nil
	}
	for _, sha := range rec.Artifacts {
		data, err := in.Read(sha)
		if err != nil {
			return fmt.Errorf("%s_facts: read artifact: %w", stage, err)
		}
		v, err := parse(data)
		if err != nil {
			return fmt.Errorf("%s_facts: %w", stage, err)
		}
		if err := visit(v, sha); err != nil {
			return err
		}
	}
	return nil
}

func stringKey(pairs ...any) map[string]any {
	key := map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		k, _ := pairs[i].(string)
		if s, ok := pairs[i+1].(string); ok {
			if s != "" {
				key[k] = s
			}
			continue
		}
		if v, ok := pairs[i+1].(int); ok {
			key[k] = v
		}
	}
	if len(key) == 0 {
		return nil
	}
	return key
}

// ---- WhatWeb -------------------------------------------------------------

type WhatWeb struct{}

func (WhatWeb) Name() string                     { return "whatweb_facts" }
func (WhatWeb) Needs() []string                  { return []string{"whatweb"} }
func (WhatWeb) RuleSetVersion() int              { return 1 }
func (WhatWeb) Determinism() analyze.Determinism { return analyze.BestEffort }

func (WhatWeb) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "whatweb", toolout.ParseWhatWeb, func(rows []toolout.WhatWebRow, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Target)
			value := map[string]any{"status_code": row.Status}
			if plugins := boundedFacts(row.Plugins, 64, 128); len(plugins) > 0 {
				value["plugins"] = plugins
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.whatweb.fingerprint", subject, "anonymous", nil),
				Rule:        "web.whatweb.fingerprint",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:%d", row.Index),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- SSLyze --------------------------------------------------------------

type SSLyze struct{}

func (SSLyze) Name() string                     { return "sslyze_facts" }
func (SSLyze) Needs() []string                  { return []string{"sslyze"} }
func (SSLyze) RuleSetVersion() int              { return 1 }
func (SSLyze) Determinism() analyze.Determinism { return analyze.BestEffort }

func (SSLyze) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "sslyze", func(b []byte) (*toolout.SSLyzeTLS, error) { return toolout.ParseSSLyze(b) }, func(res *toolout.SSLyzeTLS, sha string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		value := map[string]any{}
		if s := boundedFact(res.Connectivity, 64); s != "" {
			value["connectivity"] = s
		}
		if len(res.Protocols) > 0 {
			value["protocols_offered"] = boundedFacts(res.Protocols, 16, 64)
		}
		if len(res.Ciphers) > 0 {
			value["ciphers_offered"] = boundedFacts(res.Ciphers, 256, 128)
		}
		if len(res.Certificate) > 0 {
			cert := map[string]any{}
			for k, v := range res.Certificate {
				if s := boundedFact(v, 512); s != "" {
					cert[k] = s
				}
			}
			if len(cert) > 0 {
				value["certificate"] = cert
			}
		}
		if len(value) == 0 {
			return nil
		}
		return emit(obs.Observation{
			ID:          obs.ComputeID("web.sslyze.tls", "/", "anonymous", nil),
			Rule:        "web.sslyze.tls",
			RuleVersion: 1,
			Subject:     "/",
			Identity:    "anonymous",
			Value:       value,
			Evidence: []obs.Evidence{{
				Artifact: "sha256:" + sha,
				Locator:  "json:server_scan_results[0]",
			}},
			Trust: "target-derived",
		})
	})
}

// ---- Katana --------------------------------------------------------------

type Katana struct{}

func (Katana) Name() string                     { return "katana_facts" }
func (Katana) Needs() []string                  { return []string{"katana"} }
func (Katana) RuleSetVersion() int              { return 1 }
func (Katana) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Katana) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "katana", toolout.ParseKatana, func(rows []toolout.KatanaRow, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Path)
			if strings.HasPrefix(row.Path, "/") {
				subject = row.Path
			}
			value := map[string]any{"status_code": row.StatusCode}
			if s := boundedFact(row.Method, 16); s != "" {
				value["method"] = s
			}
			if s := boundedFact(row.ContentType, 256); s != "" {
				value["content_type"] = s
			}
			key := stringKey("method", row.Method)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.katana.endpoint", subject, "anonymous", key),
				Rule:        "web.katana.endpoint",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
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
		return nil
	})
}

// ---- ffuf ----------------------------------------------------------------

type FFUF struct{}

func (FFUF) Name() string                     { return "ffuf_facts" }
func (FFUF) Needs() []string                  { return []string{"ffuf"} }
func (FFUF) RuleSetVersion() int              { return 1 }
func (FFUF) Determinism() analyze.Determinism { return analyze.BestEffort }

func (FFUF) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "ffuf", toolout.ParseFFUF, func(rows []toolout.FFUFMatch, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Path)
			value := map[string]any{
				"status_code": row.StatusCode,
				"length":      row.Length,
				"words":       row.Words,
				"lines":       row.Lines,
			}
			if s := boundedFact(row.ContentType, 256); s != "" {
				value["content_type"] = s
			}
			if s := boundedFact(row.RedirectLocation, 512); s != "" {
				value["redirect_location"] = s
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.ffuf.match", subject, "anonymous", nil),
				Rule:        "web.ffuf.match",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:results[%d]", row.Index-1),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- Schemathesis --------------------------------------------------------

type Schemathesis struct{}

func (Schemathesis) Name() string                     { return "schemathesis_facts" }
func (Schemathesis) Needs() []string                  { return []string{"schemathesis"} }
func (Schemathesis) RuleSetVersion() int              { return 1 }
func (Schemathesis) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Schemathesis) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "schemathesis", toolout.ParseSchemathesis, func(rows []toolout.SchemathesisCase, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.Name, 512)
			if subject == "" {
				subject = "testcase"
			}
			value := map[string]any{"outcome": boundedFact(row.Outcome, 32)}
			if s := boundedFact(row.Class, 512); s != "" {
				value["class"] = s
			}
			key := stringKey("class", row.Class)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("api.schemathesis.case", subject, "anonymous", key),
				Rule:        "api.schemathesis.case",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("xml:testcase[%d]", row.Index),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- Nuclei --------------------------------------------------------------

type Nuclei struct{}

func (Nuclei) Name() string                     { return "nuclei_facts" }
func (Nuclei) Needs() []string                  { return []string{"nuclei"} }
func (Nuclei) RuleSetVersion() int              { return 1 }
func (Nuclei) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Nuclei) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "nuclei", toolout.ParseNuclei, func(rows []toolout.NucleiMatch, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Path)
			value := map[string]any{
				"template_id": boundedFact(row.TemplateID, 256),
			}
			if s := boundedFact(row.Matcher, 256); s != "" {
				value["matcher"] = s
			}
			if s := boundedFact(row.Type, 64); s != "" {
				value["type"] = s
			}
			if ext := boundedFacts(row.Extracted, 64, 256); len(ext) > 0 {
				value["extracted"] = ext
			}
			key := stringKey("template_id", row.TemplateID, "matcher", row.Matcher, "type", row.Type)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.nuclei.match", subject, "anonymous", key),
				Rule:        "web.nuclei.match",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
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
		return nil
	})
}

// ---- ZAP -----------------------------------------------------------------

type ZAP struct{}

func (ZAP) Name() string                     { return "zap_facts" }
func (ZAP) Needs() []string                  { return []string{"zap"} }
func (ZAP) RuleSetVersion() int              { return 1 }
func (ZAP) Determinism() analyze.Determinism { return analyze.BestEffort }

func (ZAP) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "zap", toolout.ParseZAP, func(rows []toolout.ZapFinding, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Path)
			value := map[string]any{}
			if s := boundedFact(row.PluginID, 64); s != "" {
				value["plugin_id"] = s
			}
			if s := boundedFact(row.AlertRef, 128); s != "" {
				value["alert_ref"] = s
			}
			if s := boundedFact(row.Name, 256); s != "" {
				value["name"] = s
			}
			if s := boundedFact(row.Method, 16); s != "" {
				value["method"] = s
			}
			if s := boundedFact(row.Param, 256); s != "" {
				value["param"] = s
			}
			key := stringKey("plugin_id", row.PluginID, "alert_ref", row.AlertRef,
				"method", row.Method, "param", row.Param)
			if len(value) == 0 {
				continue
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.zap.alert", subject, "anonymous", key),
				Rule:        "web.zap.alert",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  row.Locator,
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- Wapiti --------------------------------------------------------------

type Wapiti struct{}

func (Wapiti) Name() string                     { return "wapiti_facts" }
func (Wapiti) Needs() []string                  { return []string{"wapiti"} }
func (Wapiti) RuleSetVersion() int              { return 1 }
func (Wapiti) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Wapiti) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "wapiti", toolout.ParseWapiti, func(rows []toolout.WapitiResult, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := factPath(row.Path)
			value := map[string]any{
				"category": boundedFact(row.Category, 128),
			}
			if s := boundedFact(row.Method, 16); s != "" {
				value["method"] = s
			}
			if s := boundedFact(row.Parameter, 256); s != "" {
				value["parameter"] = s
			}
			key := stringKey("category", row.Category, "method", row.Method, "parameter", row.Parameter)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("web.wapiti.result", subject, "anonymous", key),
				Rule:        "web.wapiti.result",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  row.Locator,
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- nmap ----------------------------------------------------------------

type Nmap struct{}

func (Nmap) Name() string                     { return "nmap_facts" }
func (Nmap) Needs() []string                  { return []string{"nmap"} }
func (Nmap) RuleSetVersion() int              { return 1 }
func (Nmap) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Nmap) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "nmap", toolout.ParseNmap, func(rows []toolout.NmapPort, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			proto := boundedFact(row.Protocol, 16)
			if proto == "" {
				proto = "tcp"
			}
			subject := fmt.Sprintf("port:%d/%s", row.PortID, proto)
			value := map[string]any{
				"port":     row.PortID,
				"protocol": proto,
				"state":    boundedFact(row.State, 32),
			}
			for k, v := range map[string]string{
				"service": row.Service, "product": row.Product,
				"version": row.Version, "extra_info": row.ExtraInfo,
			} {
				if s := boundedFact(v, 256); s != "" {
					value[k] = s
				}
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("net.nmap.port", subject, "anonymous", nil),
				Rule:        "net.nmap.port",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  row.Locator,
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}
