package capture

import (
	"context"
	"time"

	"nyx/internal/artifact"
	"nyx/internal/netbound"
	"nyx/internal/scope"
	"nyx/internal/target"
)

// ResolvedIdentity is a scope.Identity with secrets resolved.
type ResolvedIdentity struct {
	Name    string
	Header  map[string]string
	Check   scope.SessionCheck
	Secrets []string
}

type Input struct {
	Target        target.Target
	Scope         *scope.Scope
	Policy        *netbound.Policy
	Store         *artifact.Store
	Records       map[string]*Record
	Identities    []ResolvedIdentity
	RatePerMinute int
	Concurrency   int
	Timeout       time.Duration
}

type Record struct {
	Stage     string         `json:"stage"`
	Status    string         `json:"status,omitempty"` // "" or "complete" = complete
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
