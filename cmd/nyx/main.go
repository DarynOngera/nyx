package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"nyx/internal/diff"
	"nyx/internal/digest"
	"nyx/internal/handoff"
	"nyx/internal/manifest"
	"nyx/internal/obs"
	"nyx/internal/profile"
	"nyx/internal/runner"
	"nyx/internal/scope"
	"nyx/internal/target"
	"nyx/internal/toolrun"
	"nyx/internal/worker"
)

const version = "0.4.0-dev"

func main() {
	if handled, code := toolrun.MaybeHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) >= 2 && os.Args[1] == "__worker" {
		os.Exit(worker.Main(os.Args[2:]))
	}
	os.Exit(cliMain(os.Args[1:]))
}

func cliMain(args []string) int {
	if len(args) == 0 {
		usage()
		return 1
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "digest":
		return cmdDigest(args[1:])
	case "diff":
		return cmdDiff(args[1:])
	case "handoff":
		return cmdHandoff(args[1:])
	case "version":
		fmt.Println("nyx", version)
		return 0
	default:
		usage()
		return 1
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `nyx — reproducible security triage

  nyx run --profile FILE --scope FILE --target PATH_OR_URL --out DIR [--name NAME] [--handoff NAME]
	nyx digest RUN_DIR [--profile PROFILE] [--baseline BASELINE_DIR] [--max-bytes N] [--max-parts N]
  nyx diff RUN_A RUN_B
  nyx handoff NAME RUN_DIR
  nyx version`)
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "path to profile YAML")
	scopePath := fs.String("scope", "", "path to scope YAML")
	targetPath := fs.String("target", "", "file path (elf/pe) or URL (web)")
	targetName := fs.String("name", "", "stable name for the target")
	outDir := fs.String("out", "", "run output directory (must be empty or absent)")
	handoffName := fs.String("handoff", "", "handoff name from ~/.config/nyx/handoffs.yaml")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *profilePath == "" || *scopePath == "" || *targetPath == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "run: --profile, --scope, --target, --out required")
		return 1
	}
	if entries, rerr := os.ReadDir(*outDir); rerr == nil && len(entries) > 0 {
		fmt.Fprintf(os.Stderr, "run: output directory %q is not empty; use a fresh directory\n", *outDir)
		return 3
	}

	p, err := profile.Load(*profilePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	s, err := scope.Load(*scopePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	t, err := buildTarget(p.TargetKind, *targetPath, *targetName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	r := runner.New(runner.Config{
		Target:     t,
		Scope:      s,
		Profile:    p,
		RunDir:     *outDir,
		NyxVersion: version,
	})

	m, code, err := r.Run(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		return code
	}
	fmt.Printf("run %s: %s\n", *outDir, m.Status)

	if *handoffName != "" {
		if herr := runHandoff(*handoffName, *outDir); herr != nil {
			fmt.Fprintln(os.Stderr, "handoff:", herr)
		}
	}
	return code
}
func cmdDigest(args []string) int {
	fs := flag.NewFlagSet("digest", flag.ContinueOnError)
	baselineDir := fs.String("baseline", "", "optional baseline run for changes-first ordering")
	profilePath := fs.String("profile", "", "optional profile YAML; supplies digest_max_bytes/max_parts defaults")
	maxBytes := fs.Int("max-bytes", 0, "max bytes per part (overrides profile)")
	maxParts := fs.Int("max-parts", 0, "max number of parts (overrides profile)")
	flagArgs, positional := splitDigestArgs(args)
	if err := fs.Parse(flagArgs); err != nil {
		return 1
	}
	if fs.NArg() != 0 || len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "digest: exactly one RUN_DIR required")
		return 1
	}
	runDir := positional[0]

	r, err := loadRun(runDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	// Precedence: explicit flag > profile > built-in default (1200 / 1).
	opts := digest.Options{MaxBytes: 1200, MaxParts: 1}
	if *profilePath != "" {
		p, perr := profile.Load(*profilePath)
		if perr != nil {
			fmt.Fprintln(os.Stderr, perr)
			return 1
		}
		opts.MaxBytes = p.Limits.DigestMaxBytes
		opts.MaxParts = p.Limits.DigestMaxParts
	}
	if *maxBytes > 0 {
		opts.MaxBytes = *maxBytes
	}
	if *maxParts > 0 {
		opts.MaxParts = *maxParts
	}

	if *baselineDir != "" {
		br, berr := loadRun(*baselineDir)
		if berr != nil {
			fmt.Fprintln(os.Stderr, berr)
			return 1
		}
		opts.Baseline = map[string]obs.Observation{}
		for _, o := range br.Observations {
			opts.Baseline[o.ID] = o
		}
	}

	parts, err := digest.Build(r.Manifest, r.Observations, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := digest.WriteParts(runDir, parts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("wrote %d digest part(s) to %s/digest/\n", len(parts), runDir)
	return 0
}

func splitDigestArgs(args []string) (flagArgs, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			positional = append(positional, a)
			continue
		}
		flagArgs = append(flagArgs, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		switch name {
		case "baseline", "profile", "max-bytes", "max-parts":
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		}
	}
	return flagArgs, positional
}

func cmdDiff(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "diff: RUN_A RUN_B required")
		return 1
	}
	a, err := loadRun(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	b, err := loadRun(args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	res, err := diff.Compare(a, b)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	printDiff(res)
	return 0
}

func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func printDiff(res *diff.Result) {
	fmt.Printf("added:   %d\n", len(res.Added))
	for _, o := range res.Added {
		fmt.Printf("  + %s %s [%s] %s\n", escapeControl(o.ID), escapeControl(o.Rule), escapeControl(o.Identity), escapeControl(o.Subject))
	}
	fmt.Printf("removed: %d\n", len(res.Removed))
	for _, o := range res.Removed {
		fmt.Printf("  - %s %s [%s] %s\n", escapeControl(o.ID), escapeControl(o.Rule), escapeControl(o.Identity), escapeControl(o.Subject))
	}
	fmt.Printf("changed: %d\n", len(res.Changed))
	for _, c := range res.Changed {
		fmt.Printf("  ~ %s %s [%s] %s\n", escapeControl(c.ID), escapeControl(c.New.Rule), escapeControl(c.New.Identity), escapeControl(c.New.Subject))
	}
	fmt.Printf("unknown: %d\n", len(res.Unknown))
	for _, id := range res.Unknown {
		fmt.Printf("  ? %s\n", escapeControl(id))
	}
}

func cmdHandoff(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "handoff: NAME RUN_DIR required")
		return 1
	}
	name, runDir := args[0], args[1]
	if err := runHandoff(name, runDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runHandoff(name, runDir string) error {
	cfg, err := handoff.LoadConfig()
	if err != nil {
		return err
	}
	entry, ok := cfg.Handoffs[name]
	if !ok {
		return fmt.Errorf("unknown handoff %q", name)
	}
	m, err := loadManifest(runDir)
	if err != nil {
		return err
	}
	localOnly, err := manifestLocalOnly(m)
	if err != nil {
		return err
	}
	parts, err := findDigestParts(runDir)
	if err != nil {
		return err
	}
	if len(parts) == 0 {
		return fmt.Errorf("no digest parts in %s", runDir)
	}
	return entry.RunIn(runDir, parts, localOnly)
}

func manifestLocalOnly(m *manifest.Manifest) (bool, error) {
	switch scope.DataPolicy(m.DataPolicy) {
	case scope.LocalOnly:
		return true, nil
	case scope.CloudAllowed:
		return false, nil
	default:
		return false, fmt.Errorf("manifest data_policy %q is missing or unknown; refusing handoff", m.DataPolicy)
	}
}

func findDigestParts(runDir string) ([]string, error) {
	dir := filepath.Join(runDir, "digest")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

func loadRun(dir string) (*diff.Run, error) {
	return diff.Load(dir)
}

func loadManifest(dir string) (*manifest.Manifest, error) {
	f, err := os.Open(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m manifest.Manifest
	derr := json.NewDecoder(f).Decode(&m)
	cerr := f.Close()
	if derr != nil || cerr != nil {
		return nil, errors.Join(derr, cerr)
	}
	if err := manifest.ValidateSchema(m.Schema); err != nil {
		return nil, err
	}
	return &m, nil
}

func loadObservations(dir string) ([]obs.Observation, error) {
	f, err := os.Open(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return nil, err
	}
	var out []obs.Observation
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var o obs.Observation
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			cerr := f.Close()
			return nil, errors.Join(err, cerr)
		}
		out = append(out, o)
	}
	serr := sc.Err()
	cerr := f.Close()
	if serr != nil || cerr != nil {
		return nil, errors.Join(serr, cerr)
	}
	return out, nil
}

func buildTarget(kind target.Kind, raw, name string) (target.Target, error) {
	switch kind {
	case target.KindWeb:
		if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			return target.Target{}, fmt.Errorf("target: invalid URL %q: %w", raw, err)
		}
		if u.Host == "" {
			return target.Target{}, fmt.Errorf("target: URL %q has no host", raw)
		}
		if name == "" {
			name = u.Hostname()
		}
		return target.Target{Kind: kind, Name: name, Origin: u.Scheme + "://" + u.Host}, nil
	default:
		if name == "" {
			name = filepath.Base(raw)
		}
		return target.Target{Kind: kind, Name: name, Path: raw}, nil
	}
}
