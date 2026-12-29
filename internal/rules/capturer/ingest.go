package capturer

import (
	"context"
	"errors"
	"fmt"
	"os"

	"nyx/internal/capture"
)

const maxInputBytes = 512 << 20

type Ingest struct{}

func (Ingest) Name() string                     { return "ingest" }
func (Ingest) Needs() []string                  { return nil }
func (Ingest) Determinism() capture.Determinism { return capture.Guaranteed }

func (Ingest) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Path == "" {
		return nil, fmt.Errorf("ingest: target path empty")
	}
	f, err := os.Open(in.Target.Path)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		cerr := f.Close()
		return nil, fmt.Errorf("ingest: stat: %w", errors.Join(err, cerr))
	}
	if st.Size() > maxInputBytes {
		cerr := f.Close()
		if cerr != nil {
			return nil, fmt.Errorf("ingest: input is %d bytes, limit is %d (close: %v)", st.Size(), int64(maxInputBytes), cerr)
		}
		return nil, fmt.Errorf("ingest: input is %d bytes, limit is %d", st.Size(), int64(maxInputBytes))
	}
	sha, serr := in.Store.WriteStream(f, maxInputBytes)
	cerr := f.Close()
	if serr != nil || cerr != nil {
		return nil, fmt.Errorf("ingest: store: %w", errors.Join(serr, cerr))
	}
	return &capture.Record{Stage: "ingest", Artifacts: []string{sha}}, nil
}
