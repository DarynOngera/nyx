package handoff

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Entry struct {
	Dir   string   `yaml:"dir"`
	Argv  []string `yaml:"argv"`
	Model string   `yaml:"models"` // "local" | "cloud"; empty defaults to cloud
}

type Config struct {
	Handoffs map[string]Entry `yaml:"handoffs"`
}

func LoadConfig() (*Config, error) {
	path := os.Getenv("NYX_HANDOFFS")
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return &Config{Handoffs: map[string]Entry{}}, nil
		}
		path = filepath.Join(home, ".config", "nyx", "handoffs.yaml")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{Handoffs: map[string]Entry{}}, nil
		}
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("handoff: %w", err)
	}
	return &c, nil
}

// Run executes the handoff for each digest part.
// Locality defaults to "cloud" so local-only refuses an unqualified handoff.
func (e Entry) Run(digestParts []string, localOnly bool) error {
	locality := e.Model
	if locality == "" {
		locality = "cloud"
	}
	if locality == "cloud" && localOnly {
		return fmt.Errorf("handoff declared cloud; data_policy is local-only")
	}
	if len(e.Argv) == 0 {
		return fmt.Errorf("handoff argv is empty")
	}
	for _, part := range digestParts {
		argv := make([]string, len(e.Argv))
		for i, a := range e.Argv {
			if a == "{digest}" {
				argv[i] = part
			} else {
				argv[i] = a
			}
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = e.Dir
		cmd.Env = os.Environ()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("handoff part %s: %w", part, err)
		}
	}
	return nil
}
