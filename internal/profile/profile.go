package profile

import (
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"nyx/internal/target"
)

type Limits struct {
	RatePerMinute   int           `yaml:"rate_per_minute"`
	Concurrency     int           `yaml:"concurrency"`
	Timeout         time.Duration `yaml:"timeout"`
	MaxObservations int           `yaml:"max_observations"`
	MaxBytes        int64         `yaml:"max_bytes"`
}

type Profile struct {
	TargetKind target.Kind `yaml:"target"`
	Analyze    []string    `yaml:"analyze"`
	Limits     Limits      `yaml:"limits"`
}

func Load(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Profile) validate() error {
	switch p.TargetKind {
	case target.KindWeb, target.KindELF, target.KindPE:
	default:
		return fmt.Errorf("profile: unknown target %q", p.TargetKind)
	}
	if len(p.Analyze) == 0 {
		return errors.New("profile: analyze is empty")
	}
	if p.Limits.RatePerMinute <= 0 {
		p.Limits.RatePerMinute = 30
	}
	if p.Limits.Concurrency <= 0 {
		p.Limits.Concurrency = 2
	}
	if p.Limits.Timeout <= 0 {
		p.Limits.Timeout = 10 * time.Second
	}
	return nil
}
