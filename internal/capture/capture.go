package capture

import (
	"context"

	"nyx/internal/artifact"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

type Input struct {
	Target  target.Target
	Scope   *scope.Scope
	Policy  *netbound.Policy
	Store   *artifact.Store
	Records map[string]*Record
}

type Record struct {
	Stage     string         `json:"stage"`
	Artifacts []string       `json:"artifacts,omitempty"`
	Notes     string         `json:"notes,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

type Determinism string

const (
	Guaranteed Determinism = "guaranteed"
	BestEffort Determinism = "best_effort"
)

type Capturer interface {
	Name() string
	Needs() []string
	Capture(ctx context.Context, in Input) (*Record, error)
	Determinism() Determinism
}
