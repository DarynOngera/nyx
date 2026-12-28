package profile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	DigestMaxBytes  int           `yaml:"digest_max_bytes"`
	DigestMaxParts  int           `yaml:"digest_max_parts"`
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
	if err := decodeStrict(data, &p); err != nil {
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
	if p.Limits.DigestMaxBytes <= 0 {
		p.Limits.DigestMaxBytes = 1200
	}
	if p.Limits.DigestMaxParts <= 0 {
		p.Limits.DigestMaxParts = 1
	}
	return nil
}

func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple YAML documents")
		}
		return err
	}
	return nil
}
