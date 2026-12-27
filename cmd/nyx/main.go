package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"nyx/internal/profile"
	"nyx/internal/runner"
	"nyx/internal/scope"
	"nyx/internal/target"
	"nyx/internal/worker"
)

const version = "0.3.0-dev"

func main() {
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

  nyx run --profile FILE --scope FILE --target PATH_OR_URL --out DIR [--name NAME]
  nyx version`)
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "path to profile YAML")
	scopePath := fs.String("scope", "", "path to scope YAML")
	targetPath := fs.String("target", "", "file path (elf/pe) or URL (web)")
	targetName := fs.String("name", "", "stable name for the target")
	outDir := fs.String("out", "", "run output directory (must be empty or absent)")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *profilePath == "" || *scopePath == "" || *targetPath == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "run: --profile, --scope, --target, --out required")
		return 1
	}

	// Design: no resume; a finished run is never edited. Refuse a populated
	// output directory before doing any work.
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
	return code
}

// buildTarget normalizes --target according to the profile's target kind.
// Web: a URL (scheme optional, defaults to https). Binary: a local file path.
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
		return target.Target{
			Kind:   kind,
			Name:   name,
			Origin: u.Scheme + "://" + u.Host,
		}, nil
	default:
		if name == "" {
			name = filepath.Base(raw)
		}
		return target.Target{
			Kind: kind,
			Name: name,
			Path: raw,
		}, nil
	}
}
