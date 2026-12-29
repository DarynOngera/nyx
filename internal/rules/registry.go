package rules

import (
	"nyx/internal/analyze"
	"nyx/internal/capture"
	"nyx/internal/rules/analyzer"
	"nyx/internal/rules/capturer"
)

func Capturers() []capture.Capturer {
	return []capture.Capturer{
		capturer.Ingest{},
		capturer.Resolve{},
		capturer.TLS{},
		capturer.HTTP{},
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
	}
}
