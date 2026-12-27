package capturer

import (
	"context"
	"fmt"
	"os"

	"nyx/internal/capture"
)

type Ingest struct{}

func (Ingest) Name() string                     { return "ingest" }
func (Ingest) Needs() []string                  { return nil }
func (Ingest) Determinism() capture.Determinism { return capture.Guaranteed }

func (Ingest) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Path == "" {
		return nil, fmt.Errorf("ingest: target path empty")
	}
	data, err := os.ReadFile(in.Target.Path)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	sha, err := in.Store.Write(data)
	if err != nil {
		return nil, fmt.Errorf("ingest: store: %w", err)
	}
	return &capture.Record{Stage: "ingest", Artifacts: []string{sha}}, nil
}
