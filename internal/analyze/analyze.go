package analyze

import (
	"context"

	"nyx/internal/capture"
	"nyx/internal/obs"
)

type Artifacts interface {
	List() ([]string, error)
	Read(sha256 string) ([]byte, error)
	Records() map[string]*capture.Record
}

type Determinism string

const (
	Guaranteed Determinism = "guaranteed"
	BestEffort Determinism = "best_effort"
)

type Analyzer interface {
	Name() string
	Needs() []string
	RuleSetVersion() int
	Determinism() Determinism
	Analyze(ctx context.Context, in Artifacts, emit func(obs.Observation) error) error
}
