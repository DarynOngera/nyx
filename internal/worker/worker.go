package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"nyx/internal/analyze"
	"nyx/internal/artifact"
	"nyx/internal/capture"
	"nyx/internal/obs"
	"nyx/internal/rules"
)

func Main(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: __worker <analyzer> <run-dir>")
		return 1
	}
	name, runDir := args[0], args[1]

	if err := setLimits(); err != nil {
		fmt.Fprintln(os.Stderr, "worker: limits:", err)
		return 1
	}

	var a analyze.Analyzer
	for _, cand := range rules.Analyzers() {
		if cand.Name() == name {
			a = cand
			break
		}
	}
	if a == nil {
		fmt.Fprintf(os.Stderr, "worker: unknown analyzer %q\n", name)
		return 1
	}

	in, err := loadArtifacts(runDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "worker: input:", err)
		return 1
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	emit := func(o obs.Observation) error { return enc.Encode(o) }
	if err := a.Analyze(context.Background(), in, emit); err != nil {
		fmt.Fprintln(os.Stderr, "worker: analyze:", err)
		return 1
	}
	return 0
}

type artifacts struct {
	store   *artifact.Store
	records map[string]*capture.Record
}

func (a *artifacts) List() ([]string, error)             { return a.store.List() }
func (a *artifacts) Read(s string) ([]byte, error)       { return a.store.Read(s) }
func (a *artifacts) Records() map[string]*capture.Record { return a.records }

func loadArtifacts(runDir string) (*artifacts, error) {
	records := map[string]*capture.Record{}
	f, err := os.Open(filepath.Join(runDir, "captures.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("worker: captures: %w", err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		var r capture.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			cerr := f.Close()
			if cerr != nil {
				return nil, fmt.Errorf("worker: captures line %d: %w (close: %v)", line, err, cerr)
			}
			return nil, fmt.Errorf("worker: captures line %d: %w", line, err)
		}
		rec := r
		records[r.Stage] = &rec
	}
	scanErr := sc.Err()
	if scanErr != nil {
		cerr := f.Close()
		if cerr != nil {
			return nil, fmt.Errorf("worker: scan captures: %w (close: %v)", scanErr, cerr)
		}
		return nil, fmt.Errorf("worker: scan captures: %w", scanErr)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("worker: close captures: %w", err)
	}
	return &artifacts{store: artifact.New(runDir), records: records}, nil
}

var _ = obs.Observation{}
