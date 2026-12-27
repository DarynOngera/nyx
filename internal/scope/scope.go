package scope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type DataPolicy string

const (
	LocalOnly    DataPolicy = "local-only"
	CloudAllowed DataPolicy = "cloud-allowed"
)

type TimeWindow struct {
	NotBefore *time.Time `yaml:"not_before"`
	NotAfter  *time.Time `yaml:"not_after"`
}

type Scope struct {
	AssessmentID  string     `yaml:"assessment_id"`
	AuthReference string     `yaml:"authorization_reference"`
	AllowedHosts  []string   `yaml:"allowed_hosts"`
	ExcludedHosts []string   `yaml:"excluded_hosts"`
	AllowedNets   []string   `yaml:"allowed_networks"`
	Active        bool       `yaml:"active"`
	Execute       bool       `yaml:"execute"`
	TimeWindow    TimeWindow `yaml:"time_window"`
	DataPolicy    DataPolicy `yaml:"data_policy"`

	hash string
}

func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Scope
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	if s.DataPolicy == "" {
		s.DataPolicy = LocalOnly
	}
	if err := s.validate(time.Now()); err != nil {
		return nil, err
	}
	s.hash = s.computeHash()
	return &s, nil
}

func (s *Scope) validate(now time.Time) error {
	if s.AssessmentID == "" {
		return errors.New("scope: assessment_id required")
	}
	if s.AuthReference == "" {
		return errors.New("scope: authorization_reference required")
	}
	switch s.DataPolicy {
	case LocalOnly, CloudAllowed:
	default:
		return fmt.Errorf("scope: unknown data_policy %q", s.DataPolicy)
	}
	if s.TimeWindow.NotBefore != nil && now.Before(*s.TimeWindow.NotBefore) {
		return errors.New("scope: now is before window")
	}
	if s.TimeWindow.NotAfter != nil && now.After(*s.TimeWindow.NotAfter) {
		return errors.New("scope: now is after window")
	}
	return nil
}

func (s *Scope) Hash() string { return s.hash }

func (s *Scope) computeHash() string {
	b, _ := json.Marshal(struct {
		AssessmentID, AuthReference string
		AllowedHosts, ExcludedHosts []string
		AllowedNets                 []string
		Active, Execute             bool
		DataPolicy                  DataPolicy
	}{
		s.AssessmentID, s.AuthReference,
		s.AllowedHosts, s.ExcludedHosts, s.AllowedNets,
		s.Active, s.Execute, s.DataPolicy,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
