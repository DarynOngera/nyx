package manifest

import (
	"encoding/json"
	"os"
	"path/filepath"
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

const SchemaVersion = "2.0"

func WriteAtomic(dir string, m *Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "manifest.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "manifest.json"))
}

func (m *Manifest) OverallStatus() Status {
	for _, s := range m.Stages {
		if s.Status == Failed || s.Status == Partial {
			return Partial
		}
	}
	return Complete
}
