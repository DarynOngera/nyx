package rules

import (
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
	}
}

// Tool describes an opt-in external tool adapter and its gating requirements.
type Tool struct {
	Name            string
	Capture         string
	Analyzer        string
	TargetKind      target.Kind
	RequiresActive  bool
	RequiresExecute bool
	RequiresHTTPS   bool
}

var tools = []Tool{
	{
		Name:           "httpx",
		Capture:        "httpx",
		Analyzer:       "httpx_facts",
		TargetKind:     target.KindWeb,
		RequiresActive: true,
	},
	{
		Name:           "testssl",
		Capture:        "testssl",
		Analyzer:       "testssl_facts",
		TargetKind:     target.KindWeb,
		RequiresActive: true,
		RequiresHTTPS:  true,
	},
}

// Tools returns the registered external tool adapters.
func Tools() []Tool {
	out := make([]Tool, len(tools))
	copy(out, tools)
	return out
}

// ToolByName resolves a profile tools entry. The historical executable name
// testssl.sh is accepted as an alias for the canonical testssl adapter.
func ToolByName(name string) (Tool, bool) {
	if name == "testssl.sh" {
		name = "testssl"
	}
	for _, t := range tools {
		if t.Name == name {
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
