package handoff

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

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
	if err := decodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("handoff: %w", err)
	}
	for name, e := range c.Handoffs {
		switch e.Model {
		case "", "local", "cloud":
		default:
			return nil, fmt.Errorf("handoff %q: unknown models %q", name, e.Model)
		}
	}
	return &c, nil
}

// Run executes the handoff for each digest part. Run paths are derived from
// each digest part when it lives in a run's digest directory.
// Locality defaults to "cloud" so local-only refuses an unqualified handoff.
func (e Entry) Run(digestParts []string, localOnly bool) error {
	return e.RunIn("", digestParts, localOnly)
}

// RunIn executes the handoff for each digest part with an explicit run
// directory. Placeholders {digest}, {run}, {observations} and {manifest} are
// replaced with absolute paths; unknown placeholders are passed through
// unchanged. Locality defaults to "cloud" so local-only refuses an unqualified
// handoff.
func (e Entry) RunIn(runDir string, digestParts []string, localOnly bool) error {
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
	var absRun string
	if runDir != "" {
		abs, err := filepath.Abs(runDir)
		if err != nil {
			return fmt.Errorf("handoff run path: %w", err)
		}
		absRun = abs
	}
	parts := digestParts
	if !usesDigestPlaceholder(e.Argv) && len(parts) > 1 {
		// Run-level placeholders ({run}, {observations}, {manifest}) describe
		// the run as a whole, so do not invoke the command once per part.
		parts = parts[:1]
	}
	for _, part := range parts {
		abs, err := filepath.Abs(part)
		if err != nil {
			return fmt.Errorf("handoff digest path: %w", err)
		}
		run := absRun
		if run == "" {
			run = deriveRunDir(abs)
		}
		vals := map[string]string{
			"{digest}":       abs,
			"{run}":          run,
			"{observations}": filepath.Join(run, "observations.jsonl"),
			"{manifest}":     filepath.Join(run, "manifest.json"),
		}
		argv := make([]string, len(e.Argv))
		for i, a := range e.Argv {
			argv[i] = expandHandoffArg(a, vals)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = e.Dir
		cmd.Env = handoffEnv()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("handoff part %s: %w", part, err)
		}
	}
	return nil
}

func deriveRunDir(absDigest string) string {
	parent := filepath.Dir(absDigest)
	if filepath.Base(parent) == "digest" {
		return filepath.Dir(parent)
	}
	return parent
}

func usesDigestPlaceholder(argv []string) bool {
	for _, a := range argv {
		if strings.Contains(a, "{digest}") {
			return true
		}
	}
	return false
}

func expandHandoffArg(arg string, vals map[string]string) string {
	if v, ok := vals[arg]; ok {
		return v
	}
	return strings.NewReplacer(
		"{digest}", vals["{digest}"],
		"{run}", vals["{run}"],
		"{observations}", vals["{observations}"],
		"{manifest}", vals["{manifest}"],
	).Replace(arg)
}

func handoffEnv() []string {
	names := []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"}
	var env []string
	for _, name := range names {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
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
			return fmt.Errorf("multiple YAML documents")
		}
		return err
	}
	return nil
}
