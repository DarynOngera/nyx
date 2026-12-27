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

func Analyzers() []analyze.Analyzer {
	return []analyze.Analyzer{
		analyzer.Identify{},
		analyzer.Headers{},
		analyzer.Cookies{},
		analyzer.Redirects{},
	}
}
