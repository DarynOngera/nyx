package capturer

import (
	"context"
	"time"

	"nyx/internal/capture"
	"nyx/internal/toolout"
)

const defaultLocalToolTimeout = 5 * time.Minute

// Capa is the contained local binary capability adapter.
type Capa struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Capa) Name() string                     { return "capa" }
func (Capa) Needs() []string                  { return []string{"ingest"} }
func (Capa) Determinism() capture.Determinism { return capture.BestEffort }

func (c Capa) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "capa", ToolPath: c.ToolPath, Binaries: []string{"capa"},
		PrefixArgs: c.PrefixArgs, Timeout: toolTimeout(c.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{"-j", targetPath}
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseCapa(data)
			return err
		},
	})
}

const yaraBaselineRules = `rule nyx_elf_binary {
  meta:
    author = "nyx"
  strings:
    $magic = { 7F 45 4C 46 }
  condition:
    $magic at 0
}

rule nyx_pe_binary {
  meta:
    author = "nyx"
  strings:
    $magic = { 4D 5A }
  condition:
    $magic at 0
}
`

// YaraX is the contained YARA-X adapter. It scans with a fixed built-in rule
// set written into the private work directory.
type YaraX struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (YaraX) Name() string                     { return "yara-x" }
func (YaraX) Needs() []string                  { return []string{"ingest"} }
func (YaraX) Determinism() capture.Determinism { return capture.BestEffort }

func (y YaraX) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "yara-x", ToolPath: y.ToolPath,
		Binaries:   []string{"yr", "yara-x", "yara_x"},
		PrefixArgs: y.PrefixArgs, Timeout: toolTimeout(y.Timeout, defaultLocalToolTimeout),
		Prepare: func(dir, targetPath string) error {
			return writeToolFile(dir, "nyx_rules.yar", yaraBaselineRules)
		},
		Args: func(dir, targetPath string) []string {
			return []string{"scan", "--output-format", "json", "nyx_rules.yar", targetPath}
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseYaraX(data)
			return err
		},
	})
}

// FLOSS is the contained local string extraction adapter.
type FLOSS struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (FLOSS) Name() string                     { return "floss" }
func (FLOSS) Needs() []string                  { return []string{"ingest"} }
func (FLOSS) Determinism() capture.Determinism { return capture.BestEffort }

func (f FLOSS) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "floss", ToolPath: f.ToolPath, Binaries: []string{"floss"},
		PrefixArgs: f.PrefixArgs, Timeout: toolTimeout(f.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{"-j", targetPath}
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseFLOSS(data)
			return err
		},
	})
}

// Gitleaks is the contained local secret scan adapter. Findings omit secret
// and match values from observations.
type Gitleaks struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Gitleaks) Name() string                     { return "gitleaks" }
func (Gitleaks) Needs() []string                  { return []string{"ingest"} }
func (Gitleaks) Determinism() capture.Determinism { return capture.BestEffort }

func (g Gitleaks) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "gitleaks", ToolPath: g.ToolPath, Binaries: []string{"gitleaks"},
		PrefixArgs: g.PrefixArgs, Timeout: toolTimeout(g.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{
				"detect", "--no-git", "--source", targetPath,
				"--report-format", "json", "--report-path", "gitleaks.json",
				"--no-banner",
			}
		},
		OutputFile: "gitleaks.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseGitleaks(data)
			return err
		},
	})
}

// Syft is the contained local SBOM adapter.
type Syft struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Syft) Name() string                     { return "syft" }
func (Syft) Needs() []string                  { return []string{"ingest"} }
func (Syft) Determinism() capture.Determinism { return capture.BestEffort }

func (s Syft) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "syft", ToolPath: s.ToolPath, Binaries: []string{"syft"},
		PrefixArgs: s.PrefixArgs, Timeout: toolTimeout(s.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{"file:" + targetPath, "-o", "syft-json=syft.json", "-q"}
		},
		OutputFile: "syft.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseSyft(data)
			return err
		},
	})
}

// Grype is the contained local dependency vulnerability fact adapter. The
// database update is disabled so it cannot reach the network.
type Grype struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Grype) Name() string                     { return "grype" }
func (Grype) Needs() []string                  { return []string{"ingest"} }
func (Grype) Determinism() capture.Determinism { return capture.BestEffort }

func (g Grype) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "grype", ToolPath: g.ToolPath, Binaries: []string{"grype"},
		PrefixArgs: g.PrefixArgs, Timeout: toolTimeout(g.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{
				"-o", "json", "--file", "grype.json",
				"--db-auto-update=false", "file:" + targetPath,
			}
		},
		OutputFile: "grype.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseGrype(data)
			return err
		},
	})
}

// OSVScanner is the contained local dependency vulnerability fact adapter.
type OSVScanner struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (OSVScanner) Name() string                     { return "osv-scanner" }
func (OSVScanner) Needs() []string                  { return []string{"ingest"} }
func (OSVScanner) Determinism() capture.Determinism { return capture.BestEffort }

func (o OSVScanner) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "osv-scanner", ToolPath: o.ToolPath,
		Binaries:   []string{"osv-scanner", "osvscanner"},
		PrefixArgs: o.PrefixArgs, Timeout: toolTimeout(o.Timeout, defaultLocalToolTimeout),
		Args: func(dir, targetPath string) []string {
			return []string{
				"scan", "source", "--format", "json",
				"--output-file", "osv.json", targetPath,
			}
		},
		OutputFile: "osv.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseOSV(data)
			return err
		},
	})
}

// Strace is the contained dynamic syscall summary adapter. In addition to the
// execute: true gate, operators must run it only inside a disposable VM.
type Strace struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Strace) Name() string                     { return "strace" }
func (Strace) Needs() []string                  { return []string{"ingest"} }
func (Strace) Determinism() capture.Determinism { return capture.BestEffort }

func (s Strace) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "strace", ToolPath: s.ToolPath, Binaries: []string{"strace"},
		PrefixArgs: s.PrefixArgs, Timeout: toolTimeout(s.Timeout, defaultLocalToolTimeout),
		RequireExecute: true,
		Args: func(dir, targetPath string) []string {
			return []string{"-f", "-qq", "-c", "-o", "strace.txt", "--", targetPath}
		},
		OutputFile: "strace.txt",
		Validate: func(data []byte) error {
			_, err := toolout.ParseStrace(data)
			return err
		},
	})
}

// Frida is the contained dynamic instrumentation adapter. In addition to the
// execute: true gate, operators must run it only inside a disposable VM.
type Frida struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Frida) Name() string                     { return "frida" }
func (Frida) Needs() []string                  { return []string{"ingest"} }
func (Frida) Determinism() capture.Determinism { return capture.BestEffort }

func (f Frida) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runLocalTool(ctx, in, localToolSpec{
		Name: "frida", ToolPath: f.ToolPath,
		Binaries:   []string{"frida-trace"},
		PrefixArgs: f.PrefixArgs, Timeout: toolTimeout(f.Timeout, defaultLocalToolTimeout),
		RequireExecute: true,
		Args: func(dir, targetPath string) []string {
			return []string{
				"-f", targetPath, "-o", "frida.log", "-q",
				"-I", "*",
				"-i", "open*", "-i", "connect", "-i", "execve", "-i", "CreateFile*",
			}
		},
		OutputFile: "frida.log",
		Validate: func(data []byte) error {
			_, err := toolout.ParseFrida(data)
			return err
		},
	})
}
