package analyzer

import (
	"context"
	"fmt"

	"nyx/internal/analyze"
	"nyx/internal/obs"
)

type Identify struct{}

func (Identify) Name() string                     { return "identify" }
func (Identify) Needs() []string                  { return []string{"ingest"} }
func (Identify) RuleSetVersion() int              { return 1 }
func (Identify) Determinism() analyze.Determinism { return analyze.Guaranteed }

func (Identify) Analyze(ctx context.Context, in analyze.Artifacts, emit func(obs.Observation) error) error {
	rec := in.Records()["ingest"]
	if rec == nil {
		return nil
	}
	if len(rec.Artifacts) != 1 {
		return fmt.Errorf("identify: expected 1 ingest artifact, got %d", len(rec.Artifacts))
	}
	sha := rec.Artifacts[0]
	data, err := in.Read(sha)
	if err != nil {
		return err
	}
	format := detect(data)
	if format == "" {
		return nil
	}
	return emit(obs.Observation{
		ID:          obs.ComputeID("binary.identify", "file", "anonymous", nil),
		Rule:        "binary.identify",
		RuleVersion: 1,
		Subject:     "file",
		Identity:    "anonymous",
		Value:       format,
		Evidence:    []obs.Evidence{{Artifact: "sha256:" + sha, Locator: "byte:0"}},
		Trust:       "target-derived",
	})
}

func detect(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	if data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		class := "unknown"
		if len(data) >= 5 {
			switch data[4] {
			case 1:
				class = "32-bit"
			case 2:
				class = "64-bit"
			}
		}
		return "elf " + class
	}
	if data[0] == 'M' && data[1] == 'Z' {
		return "pe"
	}
	return ""
}
