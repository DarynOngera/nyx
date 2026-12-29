package scope

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type SessionCheck struct {
	URL                string `yaml:"url"`
	ExpectStatus       int    `yaml:"expect_status"`
	ExpectBodyContains string `yaml:"expect_body_contains,omitempty"`
}

type Identity struct {
	Name   string            `yaml:"name"`
	Header map[string]string `yaml:"header"`
	Check  SessionCheck      `yaml:"check"`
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
	Identities    []Identity `yaml:"identities"`
	Paths         []string   `yaml:"paths"`
	Exclude       []string   `yaml:"exclude"`

	hash string
}

func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Scope
	if err := decodeStrict(data, &s); err != nil {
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
	for _, h := range append(append([]string{}, s.AllowedHosts...), s.ExcludedHosts...) {
		if _, err := NormalizeHost(h); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, id := range s.Identities {
		if id.Name == "" {
			return errors.New("scope: identity missing name")
		}
		if seen[id.Name] {
			return fmt.Errorf("scope: duplicate identity %q", id.Name)
		}
		seen[id.Name] = true
		if len(id.Header) == 0 {
			return fmt.Errorf("scope: identity %q has no headers", id.Name)
		}
		if id.Check.URL == "" {
			return fmt.Errorf("scope: identity %q missing check.url", id.Name)
		}
		if id.Check.ExpectStatus == 0 {
			return fmt.Errorf("scope: identity %q missing check.expect_status", id.Name)
		}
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
		Identities                  []Identity
		Paths, Exclude              []string
	}{
		s.AssessmentID, s.AuthReference,
		s.AllowedHosts, s.ExcludedHosts, s.AllowedNets,
		s.Active, s.Execute, s.DataPolicy,
		s.Identities, s.Paths, s.Exclude,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
