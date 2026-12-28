package manifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Status string

const (
	Complete Status = "complete"
	Partial  Status = "partial"
	Failed   Status = "failed"
	Skipped  Status = "skipped"
)

type StageKind string

const (
	KindCapture  StageKind = "capture"
	KindAnalyzer StageKind = "analyzer"
)

type Determinism string

const (
	Guaranteed Determinism = "guaranteed"
	BestEffort Determinism = "best_effort"
)

type StageResult struct {
	Stage          string      `json:"stage"`
	Kind           StageKind   `json:"kind"`
	Status         Status      `json:"status"`
	Reason         string      `json:"reason,omitempty"`
	Determinism    Determinism `json:"determinism"`
	AutoAdded      bool        `json:"auto_added,omitempty"`
	RuleSetVersion int         `json:"rule_set_version,omitempty"`
}

type TargetRef struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Identity string `json:"identity"`
}

type Manifest struct {
	Schema     string        `json:"schema"`
	NyxVersion string        `json:"nyx_version"`
	Target     TargetRef     `json:"target"`
	ScopeHash  string        `json:"scope_hash"`
	ConfigHash string        `json:"config_hash"`
	DataPolicy string        `json:"data_policy"`
	Status     Status        `json:"status"`
	Stages     []StageResult `json:"stages"`
	CreatedAt  time.Time     `json:"created_at"`
}

const (
	SchemaMajor   = 2
	SchemaVersion = "2.0"
)

// ValidateSchema refuses manifests whose schema major is not supported.
func ValidateSchema(schema string) error {
	majorStr, minorStr, ok := strings.Cut(schema, ".")
	if !ok {
		return fmt.Errorf("manifest: invalid schema %q", schema)
	}
	major, err := strconv.Atoi(majorStr)
	if err != nil {
		return fmt.Errorf("manifest: invalid schema %q", schema)
	}
	minor, err := strconv.Atoi(minorStr)
	if err != nil || minor < 0 {
		return fmt.Errorf("manifest: invalid schema %q", schema)
	}
	if major != SchemaMajor {
		return fmt.Errorf("manifest: unsupported schema %q (want major %d)", schema, SchemaMajor)
	}
	return nil
}

func WriteAtomic(dir string, m *Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".manifest.json.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func(cause error) error {
		cerr := f.Close()
		rerr := os.Remove(tmp)
		return errors.Join(cause, cerr, rerr)
	}
	if err := f.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if _, err := f.Write(b); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		rerr := os.Remove(tmp)
		return errors.Join(err, rerr)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "manifest.json")); err != nil {
		rerr := os.Remove(tmp)
		return errors.Join(err, rerr)
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	return errors.Join(serr, cerr)
}

func (m *Manifest) OverallStatus() Status {
	for _, s := range m.Stages {
		if s.Status != Complete {
			return Partial
		}
	}
	return Complete
}
