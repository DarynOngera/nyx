package rules

import (
	"strings"

	"nyx/internal/analyze"
	"nyx/internal/capture"
	"nyx/internal/rules/analyzer"
	"nyx/internal/rules/capturer"
	"nyx/internal/target"
)

func Capturers() []capture.Capturer {
	return []capture.Capturer{
		capturer.Ingest{},
		capturer.Resolve{},
		capturer.TLS{},
		capturer.HTTP{},
		capturer.HTTPX{},
		capturer.TestSSL{},
		capturer.WhatWeb{},
		capturer.SSLyze{},
		capturer.Katana{},
		capturer.FFUF{},
		capturer.Schemathesis{},
		capturer.Nuclei{},
		capturer.ZAP{},
		capturer.Wapiti{},
		capturer.Nmap{},
		capturer.Capa{},
		capturer.YaraX{},
		capturer.FLOSS{},
		capturer.Gitleaks{},
		capturer.Syft{},
		capturer.Grype{},
		capturer.OSVScanner{},
		capturer.Strace{},
		capturer.Frida{},
	}
}

var ruleOwners = map[string]string{
	"web.header.hsts":            "headers",
	"web.header.xcto":            "headers",
	"web.header.xfo":             "headers",
	"web.header.csp":             "headers",
	"web.header.referrer_policy": "headers",
	"web.cookie.flags":           "cookies",
	"web.redirect.hop":           "redirects",
	"binary.identify":            "identify",
	"web.httpx.endpoint":         "httpx_facts",
	"web.testssl.tls":            "testssl_facts",
	"web.whatweb.fingerprint":    "whatweb_facts",
	"web.sslyze.tls":             "sslyze_facts",
	"web.katana.endpoint":        "katana_facts",
	"web.ffuf.match":             "ffuf_facts",
	"api.schemathesis.case":      "schemathesis_facts",
	"web.nuclei.match":           "nuclei_facts",
	"web.zap.alert":              "zap_facts",
	"web.wapiti.result":          "wapiti_facts",
	"net.nmap.port":              "nmap_facts",
	"binary.capa.capability":     "capa_facts",
	"binary.yara.match":          "yara_x_facts",
	"binary.floss.strings":       "floss_facts",
	"source.gitleaks.finding":    "gitleaks_facts",
	"dep.syft.package":           "syft_facts",
	"dep.grype.vulnerability":    "grype_facts",
	"dep.osv.vulnerability":      "osv_scanner_facts",
	"dynamic.strace.syscalls":    "strace_facts",
	"dynamic.frida.events":       "frida_facts",
}

// AnalyzerForRule returns the registered analyzer that owns a rule.
func AnalyzerForRule(rule string) string {
	return ruleOwners[rule]
}

func Analyzers() []analyze.Analyzer {
	return []analyze.Analyzer{
		analyzer.Identify{},
		analyzer.Headers{},
		analyzer.Cookies{},
		analyzer.Redirects{},
		analyzer.HTTPX{},
		analyzer.TestSSL{},
		analyzer.WhatWeb{},
		analyzer.SSLyze{},
		analyzer.Katana{},
		analyzer.FFUF{},
		analyzer.Schemathesis{},
		analyzer.Nuclei{},
		analyzer.ZAP{},
		analyzer.Wapiti{},
		analyzer.Nmap{},
		analyzer.Capa{},
		analyzer.YaraX{},
		analyzer.FLOSS{},
		analyzer.Gitleaks{},
		analyzer.Syft{},
		analyzer.Grype{},
		analyzer.OSVScanner{},
		analyzer.Strace{},
		analyzer.Frida{},
	}
}

// Tool describes an opt-in external tool adapter and its gating requirements.
type Tool struct {
	Name            string
	Capture         string
	Analyzer        string
	TargetKind      target.Kind
	TargetKinds     []target.Kind
	RequiresActive  bool
	RequiresExecute bool
	RequiresHTTPS   bool
}

// AllowsTarget reports whether the tool accepts the profile target kind.
func (t Tool) AllowsTarget(kind target.Kind) bool {
	if len(t.TargetKinds) > 0 {
		for _, k := range t.TargetKinds {
			if k == kind {
				return true
			}
		}
		return false
	}
	return t.TargetKind == "" || t.TargetKind == kind
}

// TargetDescription returns a stable description of accepted target kinds.
func (t Tool) TargetDescription() string {
	if len(t.TargetKinds) == 0 {
		return string(t.TargetKind)
	}
	parts := make([]string, 0, len(t.TargetKinds))
	for _, k := range t.TargetKinds {
		parts = append(parts, string(k))
	}
	return strings.Join(parts, " or ")
}

var tools = []Tool{
	{Name: "httpx", Capture: "httpx", Analyzer: "httpx_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "whatweb", Capture: "whatweb", Analyzer: "whatweb_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "testssl", Capture: "testssl", Analyzer: "testssl_facts", TargetKind: target.KindWeb, RequiresActive: true, RequiresHTTPS: true},
	{Name: "sslyze", Capture: "sslyze", Analyzer: "sslyze_facts", TargetKind: target.KindWeb, RequiresActive: true, RequiresHTTPS: true},
	{Name: "katana", Capture: "katana", Analyzer: "katana_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "ffuf", Capture: "ffuf", Analyzer: "ffuf_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "schemathesis", Capture: "schemathesis", Analyzer: "schemathesis_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "nuclei", Capture: "nuclei", Analyzer: "nuclei_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "zap", Capture: "zap", Analyzer: "zap_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "wapiti", Capture: "wapiti", Analyzer: "wapiti_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "nmap", Capture: "nmap", Analyzer: "nmap_facts", TargetKind: target.KindWeb, RequiresActive: true},
	{Name: "capa", Capture: "capa", Analyzer: "capa_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "yara-x", Capture: "yara-x", Analyzer: "yara_x_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "floss", Capture: "floss", Analyzer: "floss_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "gitleaks", Capture: "gitleaks", Analyzer: "gitleaks_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "syft", Capture: "syft", Analyzer: "syft_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "grype", Capture: "grype", Analyzer: "grype_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "osv-scanner", Capture: "osv-scanner", Analyzer: "osv_scanner_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}},
	{Name: "strace", Capture: "strace", Analyzer: "strace_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}, RequiresExecute: true},
	{Name: "frida", Capture: "frida", Analyzer: "frida_facts", TargetKinds: []target.Kind{target.KindELF, target.KindPE}, RequiresExecute: true},
}

// Tools returns the registered external tool adapters.
func Tools() []Tool {
	out := make([]Tool, len(tools))
	copy(out, tools)
	return out
}

var toolAliases = map[string]string{
	"testssl.sh":   "testssl",
	"zap-baseline": "zap",
	"zap_baseline": "zap",
	"zaproxy":      "zap",
	"yara_x":       "yara-x",
	"yara":         "yara-x",
	"osv_scanner":  "osv-scanner",
	"osvscanner":   "osv-scanner",
}

// ToolByName resolves a profile tools entry. Executable-style aliases such as
// testssl.sh, yr/yara_x and zap-baseline resolve to the canonical adapter.
func ToolByName(name string) (Tool, bool) {
	canonical := strings.ToLower(strings.TrimSpace(name))
	if alias, ok := toolAliases[canonical]; ok {
		canonical = alias
	}
	for _, t := range tools {
		if t.Name == canonical {
			return t, true
		}
	}
	return Tool{}, false
}

// ToolForAnalyzer reports the tool that owns an internal tool analyzer.
func ToolForAnalyzer(name string) (Tool, bool) {
	for _, t := range tools {
		if t.Analyzer == name {
			return t, true
		}
	}
	return Tool{}, false
}
