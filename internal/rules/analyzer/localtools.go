package analyzer

import (
	"context"
	"fmt"

	"nyx/internal/analyze"
	"nyx/internal/obs"
	"nyx/internal/toolout"
)

// ---- capa ----------------------------------------------------------------

type Capa struct{}

func (Capa) Name() string                     { return "capa_facts" }
func (Capa) Needs() []string                  { return []string{"capa"} }
func (Capa) RuleSetVersion() int              { return 1 }
func (Capa) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Capa) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "capa", toolout.ParseCapa, func(rows []toolout.CapaRule, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.Name, 512)
			if subject == "" {
				continue
			}
			value := map[string]any{}
			if s := boundedFact(row.Namespace, 256); s != "" {
				value["namespace"] = s
			}
			if a := boundedFacts(row.Attack, 64, 128); len(a) > 0 {
				value["attack"] = a
			}
			if m := boundedFacts(row.MBC, 64, 128); len(m) > 0 {
				value["mbc"] = m
			}
			key := stringKey("namespace", row.Namespace)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("binary.capa.capability", subject, "anonymous", key),
				Rule:        "binary.capa.capability",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:rules[%d]", row.Index),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- YARA-X --------------------------------------------------------------

type YaraX struct{}

func (YaraX) Name() string                     { return "yara_x_facts" }
func (YaraX) Needs() []string                  { return []string{"yara-x"} }
func (YaraX) RuleSetVersion() int              { return 1 }
func (YaraX) Determinism() analyze.Determinism { return analyze.BestEffort }

func (YaraX) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "yara-x", toolout.ParseYaraX, func(rows []toolout.YaraMatch, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.RuleID, 512)
			if subject == "" {
				continue
			}
			value := map[string]any{}
			if s := boundedFact(row.Namespace, 256); s != "" {
				value["namespace"] = s
			}
			if tags := boundedFacts(row.Tags, 32, 128); len(tags) > 0 {
				value["tags"] = tags
			}
			key := stringKey("namespace", row.Namespace)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("binary.yara.match", subject, "anonymous", key),
				Rule:        "binary.yara.match",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:match[%d]", row.Index),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- FLOSS ---------------------------------------------------------------

type FLOSS struct{}

func (FLOSS) Name() string                     { return "floss_facts" }
func (FLOSS) Needs() []string                  { return []string{"floss"} }
func (FLOSS) RuleSetVersion() int              { return 1 }
func (FLOSS) Determinism() analyze.Determinism { return analyze.BestEffort }

func (FLOSS) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "floss", toolout.ParseFLOSS, func(rows []toolout.FlossCategory, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if row.Count == 0 {
				continue
			}
			subject := boundedFact(row.Name, 64)
			if subject == "" {
				subject = "strings"
			}
			value := map[string]any{"count": row.Count}
			if ss := boundedFacts(row.Strings, 256, 256); len(ss) > 0 {
				value["strings"] = ss
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("binary.floss.strings", subject, "anonymous", nil),
				Rule:        "binary.floss.strings",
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

// ---- gitleaks ------------------------------------------------------------

type Gitleaks struct{}

func (Gitleaks) Name() string                     { return "gitleaks_facts" }
func (Gitleaks) Needs() []string                  { return []string{"gitleaks"} }
func (Gitleaks) RuleSetVersion() int              { return 1 }
func (Gitleaks) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Gitleaks) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "gitleaks", toolout.ParseGitleaks, func(rows []toolout.GitleaksFinding, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.File, 512)
			if subject == "" {
				subject = "file"
			}
			value := map[string]any{
				"rule_id": row.RuleID,
			}
			if row.StartLine > 0 {
				value["start_line"] = row.StartLine
			}
			if row.EndLine > 0 {
				value["end_line"] = row.EndLine
			}
			if tags := boundedFacts(row.Tags, 32, 128); len(tags) > 0 {
				value["tags"] = tags
			}
			key := map[string]any{
				"rule_id": row.RuleID,
			}
			if row.StartLine > 0 {
				key["start_line"] = row.StartLine
			}
			if row.EndLine > 0 {
				key["end_line"] = row.EndLine
			}
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("source.gitleaks.finding", subject, "anonymous", key),
				Rule:        "source.gitleaks.finding",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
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

// ---- Syft ----------------------------------------------------------------

type Syft struct{}

func (Syft) Name() string                     { return "syft_facts" }
func (Syft) Needs() []string                  { return []string{"syft"} }
func (Syft) RuleSetVersion() int              { return 1 }
func (Syft) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Syft) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "syft", toolout.ParseSyft, func(rows []toolout.SyftPackage, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.Name, 256)
			if subject == "" {
				continue
			}
			value := map[string]any{}
			if s := boundedFact(row.Version, 128); s != "" {
				value["version"] = s
			}
			if s := boundedFact(row.Type, 64); s != "" {
				value["type"] = s
			}
			if s := boundedFact(row.PURL, 512); s != "" {
				value["purl"] = s
			}
			if lic := boundedFacts(row.Licenses, 32, 256); len(lic) > 0 {
				value["licenses"] = lic
			}
			key := stringKey("version", row.Version, "type", row.Type, "purl", row.PURL)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("dep.syft.package", subject, "anonymous", key),
				Rule:        "dep.syft.package",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:artifacts[%d]", row.Index),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- Grype ---------------------------------------------------------------

type Grype struct{}

func (Grype) Name() string                     { return "grype_facts" }
func (Grype) Needs() []string                  { return []string{"grype"} }
func (Grype) RuleSetVersion() int              { return 1 }
func (Grype) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Grype) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "grype", toolout.ParseGrype, func(rows []toolout.GrypeFinding, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.Package, 256)
			if subject == "" {
				continue
			}
			value := map[string]any{
				"vulnerability_id": row.VulnerabilityID,
			}
			if s := boundedFact(row.Version, 128); s != "" {
				value["version"] = s
			}
			if s := boundedFact(row.PackageType, 64); s != "" {
				value["package_type"] = s
			}
			if s := boundedFact(row.PURL, 512); s != "" {
				value["purl"] = s
			}
			if s := boundedFact(row.Namespace, 128); s != "" {
				value["namespace"] = s
			}
			if fix := boundedFacts(row.FixVersions, 32, 128); len(fix) > 0 {
				value["fix_versions"] = fix
			}
			key := stringKey("vulnerability_id", row.VulnerabilityID,
				"version", row.Version, "package_type", row.PackageType,
				"namespace", row.Namespace)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("dep.grype.vulnerability", subject, "anonymous", key),
				Rule:        "dep.grype.vulnerability",
				RuleVersion: 1,
				Subject:     subject,
				Identity:    "anonymous",
				Key:         key,
				Value:       value,
				Evidence: []obs.Evidence{{
					Artifact: "sha256:" + sha,
					Locator:  fmt.Sprintf("json:matches[%d]", row.Index-1),
				}},
				Trust: "target-derived",
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- OSV-Scanner ---------------------------------------------------------

type OSVScanner struct{}

func (OSVScanner) Name() string                     { return "osv_scanner_facts" }
func (OSVScanner) Needs() []string                  { return []string{"osv-scanner"} }
func (OSVScanner) RuleSetVersion() int              { return 1 }
func (OSVScanner) Determinism() analyze.Determinism { return analyze.BestEffort }

func (OSVScanner) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "osv-scanner", toolout.ParseOSV, func(rows []toolout.OsvFinding, sha string) error {
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			subject := boundedFact(row.Package, 256)
			if subject == "" {
				continue
			}
			value := map[string]any{
				"vulnerability_id": row.ID,
			}
			if s := boundedFact(row.Version, 128); s != "" {
				value["version"] = s
			}
			if s := boundedFact(row.Ecosystem, 64); s != "" {
				value["ecosystem"] = s
			}
			if a := boundedFacts(row.Aliases, 32, 128); len(a) > 0 {
				value["aliases"] = a
			}
			key := stringKey("vulnerability_id", row.ID,
				"version", row.Version, "ecosystem", row.Ecosystem)
			if err := emit(obs.Observation{
				ID:          obs.ComputeID("dep.osv.vulnerability", subject, "anonymous", key),
				Rule:        "dep.osv.vulnerability",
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

// ---- strace --------------------------------------------------------------

type Strace struct{}

func (Strace) Name() string                     { return "strace_facts" }
func (Strace) Needs() []string                  { return []string{"strace"} }
func (Strace) RuleSetVersion() int              { return 1 }
func (Strace) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Strace) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "strace", toolout.ParseStrace, func(rows []toolout.StraceCount, sha string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		syscalls := map[string]any{}
		for i, row := range rows {
			if i >= 256 {
				break
			}
			name := boundedFact(row.Name, 128)
			if name == "" {
				continue
			}
			syscalls[name] = map[string]any{"calls": row.Calls, "errors": row.Errors}
		}
		if len(syscalls) == 0 {
			return nil
		}
		return emit(obs.Observation{
			ID:          obs.ComputeID("dynamic.strace.syscalls", "process", "anonymous", nil),
			Rule:        "dynamic.strace.syscalls",
			RuleVersion: 1,
			Subject:     "process",
			Identity:    "anonymous",
			Value:       map[string]any{"syscalls": syscalls},
			Evidence: []obs.Evidence{{
				Artifact: "sha256:" + sha,
				Locator:  "text:syscall-summary",
			}},
			Trust: "target-derived",
		})
	})
}

// ---- Frida ---------------------------------------------------------------

type Frida struct{}

func (Frida) Name() string                     { return "frida_facts" }
func (Frida) Needs() []string                  { return []string{"frida"} }
func (Frida) RuleSetVersion() int              { return 1 }
func (Frida) Determinism() analyze.Determinism { return analyze.BestEffort }

func (Frida) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	return readAndParse(in, "frida", toolout.ParseFrida, func(rows []toolout.FridaEvent, sha string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		events := map[string]any{}
		for i, row := range rows {
			if i >= 256 {
				break
			}
			name := boundedFact(row.Name, 256)
			if name == "" {
				continue
			}
			events[name] = row.Count
		}
		if len(events) == 0 {
			return nil
		}
		return emit(obs.Observation{
			ID:          obs.ComputeID("dynamic.frida.events", "process", "anonymous", nil),
			Rule:        "dynamic.frida.events",
			RuleVersion: 1,
			Subject:     "process",
			Identity:    "anonymous",
			Value:       map[string]any{"events": events},
			Evidence: []obs.Evidence{{
				Artifact: "sha256:" + sha,
				Locator:  "text:trace",
			}},
			Trust: "target-derived",
		})
	})
}
