package capturer

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nyx/internal/capture"
	"nyx/internal/toolout"
)

const defaultWebToolTimeout = 5 * time.Minute

func toolOrigin(scheme, host string, port int) string {
	hp := host
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		hp = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return scheme + "://" + hp
}

func secondsAtLeastOne(d time.Duration) int {
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	if secs > 3600 {
		secs = 3600
	}
	return secs
}

func perSecondRate(perMinute int) int {
	if perMinute <= 0 {
		return 0
	}
	r := (perMinute + 59) / 60
	if r < 1 {
		r = 1
	}
	return r
}

func concurrencyAtMost(n, max int) int {
	if n <= 0 {
		n = 1
	}
	if n > max {
		n = max
	}
	return n
}

// WhatWeb is the contained WhatWeb fingerprint adapter.
type WhatWeb struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (WhatWeb) Name() string                     { return "whatweb" }
func (WhatWeb) Needs() []string                  { return nil }
func (WhatWeb) Determinism() capture.Determinism { return capture.BestEffort }

func (w WhatWeb) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "whatweb", ToolPath: w.ToolPath, Binaries: []string{"whatweb"},
		PrefixArgs: w.PrefixArgs, Timeout: toolTimeout(w.Timeout, defaultWebToolTimeout),
		Prepare: func(dir, scheme, host string, port int, paths []string) error {
			return writeToolFile(dir, "targets.txt", safeToolURLs(scheme, host, port, paths))
		},
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			return []string{
				"--no-errors", "--color=never",
				"--log-json=whatweb.json", "--input-file=targets.txt",
			}
		},
		OutputFile: "whatweb.json",
		Validate: func(data []byte) error {
			rows, err := toolout.ParseWhatWeb(data)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return fmt.Errorf("no rows")
			}
			return nil
		},
	})
}

// SSLyze is the contained SSLyze TLS adapter.
type SSLyze struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (SSLyze) Name() string                     { return "sslyze" }
func (SSLyze) Needs() []string                  { return nil }
func (SSLyze) Determinism() capture.Determinism { return capture.BestEffort }

func (s SSLyze) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "sslyze", ToolPath: s.ToolPath, Binaries: []string{"sslyze"},
		PrefixArgs: s.PrefixArgs, Timeout: toolTimeout(s.Timeout, defaultWebToolTimeout),
		RequireHTTPS: true,
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			return []string{
				"--json_out=sslyze.json", "--quiet",
				net.JoinHostPort(host, strconv.Itoa(port)),
			}
		},
		OutputFile: "sslyze.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseSSLyze(data)
			return err
		},
	})
}

// Katana is the contained bounded endpoint discovery adapter.
type Katana struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Katana) Name() string                     { return "katana" }
func (Katana) Needs() []string                  { return nil }
func (Katana) Determinism() capture.Determinism { return capture.BestEffort }

func (k Katana) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "katana", ToolPath: k.ToolPath, Binaries: []string{"katana"},
		PrefixArgs: k.PrefixArgs, Timeout: toolTimeout(k.Timeout, defaultWebToolTimeout),
		Prepare: func(dir, scheme, host string, port int, paths []string) error {
			return writeToolFile(dir, "targets.txt", safeToolURLs(scheme, host, port, paths))
		},
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			timeout := in.Timeout
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			args := []string{
				"-u", "targets.txt", "-jsonl", "-silent", "-nc", "-duc",
				"-d", "1", "-timeout", strconv.Itoa(secondsAtLeastOne(timeout)),
				"-retry", "0", "-c", strconv.Itoa(concurrencyAtMost(in.Concurrency, 16)),
				"-ob", "-or",
			}
			if r := perSecondRate(in.RatePerMinute); r > 0 {
				args = append(args, "-rl", strconv.Itoa(r))
			}
			return args
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseKatana(data)
			return err
		},
	})
}

var ffufWordlist = []string{
	"admin", ".git/HEAD", ".env", "api", "api/v1", "backup", "config",
	"health", "login", "robots.txt", "server-status", "swagger.json",
	"openapi.json", "graphql", "metrics", "status", "version", "uploads",
	"debug", "index.php", "favicon.ico", "wp-login.php", "actuator/health",
	"api-docs", "swagger-ui.html",
}

// FFUF is the contained active directory/path discovery adapter. It uses a
// fixed built-in wordlist filtered through the scope exclusions.
type FFUF struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (FFUF) Name() string                     { return "ffuf" }
func (FFUF) Needs() []string                  { return nil }
func (FFUF) Determinism() capture.Determinism { return capture.BestEffort }

func (f FFUF) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "ffuf", ToolPath: f.ToolPath, Binaries: []string{"ffuf"},
		PrefixArgs: f.PrefixArgs, Timeout: toolTimeout(f.Timeout, defaultWebToolTimeout),
		Prepare: func(dir, scheme, host string, port int, paths []string) error {
			var words []string
			for _, w := range ffufWordlist {
				p := "/" + w
				if safeToolPath(p) && !excludedPath(p, in.Scope.Exclude) {
					words = append(words, w)
				}
			}
			if len(words) == 0 {
				return fmt.Errorf("no wordlist entries remain after exclusions")
			}
			return writeToolFile(dir, "wordlist.txt", strings.Join(words, "\n")+"\n")
		},
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			timeout := in.Timeout
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			args := []string{
				"-u", toolOrigin(scheme, host, port) + "/FUZZ",
				"-w", "wordlist.txt", "-of", "json", "-o", "ffuf.json",
				"-s", "-noninteractive",
				"-t", strconv.Itoa(concurrencyAtMost(in.Concurrency, 16)),
				"-timeout", strconv.Itoa(secondsAtLeastOne(timeout)),
				"-mc", "all",
			}
			if r := perSecondRate(in.RatePerMinute); r > 0 {
				args = append(args, "-rate", strconv.Itoa(r))
			}
			return args
		},
		OutputFile: "ffuf.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseFFUF(data)
			return err
		},
	})
}

func schemathesisSchemaPath(in capture.Input) string {
	for _, p := range toolRequestPaths(in) {
		if !safeToolPath(p) {
			continue
		}
		lower := strings.ToLower(p)
		if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			return p
		}
	}
	if !excludedPath("/openapi.json", in.Scope.Exclude) {
		return "/openapi.json"
	}
	return "/"
}

func globToRegex(g string) string {
	q := regexp.QuoteMeta(g)
	return strings.ReplaceAll(q, `\*`, `.*`)
}

func schemathesisPathFilters(in capture.Input, schemaPath string) (include, exclude string) {
	var includes []string
	for _, p := range toolRequestPaths(in) {
		includes = append(includes, regexp.QuoteMeta(p))
	}
	if len(includes) > 0 {
		include = "^(?:" + strings.Join(includes, "|") + ")$"
	}
	if len(in.Scope.Exclude) > 0 {
		var ex []string
		for _, g := range in.Scope.Exclude {
			ex = append(ex, globToRegex(g))
		}
		exclude = "^(?:" + strings.Join(ex, "|") + ")$"
	}
	return include, exclude
}

// Schemathesis is the contained active API schema testing adapter.
type Schemathesis struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Schemathesis) Name() string                     { return "schemathesis" }
func (Schemathesis) Needs() []string                  { return nil }
func (Schemathesis) Determinism() capture.Determinism { return capture.BestEffort }

func (s Schemathesis) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	schemaPath := schemathesisSchemaPath(in)
	include, exclude := schemathesisPathFilters(in, schemaPath)
	return runWebTool(ctx, in, webToolSpec{
		Name: "schemathesis", ToolPath: s.ToolPath,
		Binaries:   []string{"schemathesis", "st"},
		PrefixArgs: s.PrefixArgs, Timeout: toolTimeout(s.Timeout, maxToolTimeout),
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			origin := toolOrigin(scheme, host, port)
			timeout := in.Timeout
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			args := []string{
				"run", origin + schemaPath,
				"--base-url", origin,
				"--checks", "all",
				"--workers", strconv.Itoa(concurrencyAtMost(in.Concurrency, 8)),
				"--request-timeout", strconv.Itoa(secondsAtLeastOne(timeout)),
				"--report", "junit",
				"--report-junit-path", "schemathesis.xml",
			}
			if include != "" {
				args = append(args, "--include-path-regex", include)
			}
			if exclude != "" {
				args = append(args, "--exclude-path-regex", exclude)
			}
			return args
		},
		OutputFile: "schemathesis.xml",
		Validate: func(data []byte) error {
			_, err := toolout.ParseSchemathesis(data)
			return err
		},
	})
}

func yamlQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

func nucleiTemplate(paths []string) string {
	var b strings.Builder
	b.WriteString("id: nyx-http-baseline\n")
	b.WriteString("info:\n")
	b.WriteString("  name: nyx-http-baseline\n")
	b.WriteString("  author: nyx\n")
	b.WriteString("  severity: info\n")
	b.WriteString("http:\n")
	b.WriteString("  - method: GET\n")
	b.WriteString("    path:\n")
	for _, p := range paths {
		b.WriteString("      - ")
		b.WriteString(yamlQuote("{{BaseURL}}" + p))
		b.WriteByte('\n')
	}
	b.WriteString("    matchers:\n")
	b.WriteString("      - type: regex\n")
	b.WriteString("        part: body\n")
	b.WriteString("        regex:\n")
	b.WriteString("          - \"(?s).*\"\n")
	return b.String()
}

// Nuclei is the contained active template adapter. Only a generated fixed
// allowlist template is supplied; no external or user template directory runs.
type Nuclei struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Nuclei) Name() string                     { return "nuclei" }
func (Nuclei) Needs() []string                  { return nil }
func (Nuclei) Determinism() capture.Determinism { return capture.BestEffort }

func (n Nuclei) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "nuclei", ToolPath: n.ToolPath, Binaries: []string{"nuclei"},
		PrefixArgs: n.PrefixArgs, Timeout: toolTimeout(n.Timeout, defaultWebToolTimeout),
		Prepare: func(dir, scheme, host string, port int, paths []string) error {
			if len(paths) == 0 {
				return fmt.Errorf("no allowed request paths")
			}
			if err := writeToolFile(dir, "nyx-baseline.yaml", nucleiTemplate(paths)); err != nil {
				return err
			}
			return writeToolFile(dir, "targets.txt", toolOrigin(scheme, host, port)+"\n")
		},
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			timeout := in.Timeout
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			threads := concurrencyAtMost(in.Concurrency, 16)
			args := []string{
				"-jsonl", "-silent", "-nc", "-no-interactsh", "-disable-update-check",
				"-t", "nyx-baseline.yaml", "-l", "targets.txt",
				"-timeout", strconv.Itoa(secondsAtLeastOne(timeout)),
				"-retries", "0",
				"-concurrency", strconv.Itoa(threads),
				"-bulk-size", strconv.Itoa(threads),
			}
			if r := perSecondRate(in.RatePerMinute); r > 0 {
				args = append(args, "-rate-limit", strconv.Itoa(r))
			}
			return args
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseNuclei(data)
			return err
		},
	})
}

// ZAP is the contained ZAP baseline adapter.
type ZAP struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (ZAP) Name() string                     { return "zap" }
func (ZAP) Needs() []string                  { return nil }
func (ZAP) Determinism() capture.Determinism { return capture.BestEffort }

func (z ZAP) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "zap", ToolPath: z.ToolPath,
		Binaries:   []string{"zap-baseline.py", "zap-baseline"},
		PrefixArgs: z.PrefixArgs, Timeout: toolTimeout(z.Timeout, maxToolTimeout),
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			minutes := int((toolTimeout(z.Timeout, maxToolTimeout) + time.Minute - 1) / time.Minute)
			if minutes < 1 {
				minutes = 1
			}
			if minutes > 10 {
				minutes = 10
			}
			return []string{
				"-t", toolOrigin(scheme, host, port),
				"-J", "zap.json", "-I",
				"-m", strconv.Itoa(minutes),
				"-T", strconv.Itoa(minutes),
			}
		},
		OutputFile: "zap.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseZAP(data)
			return err
		},
	})
}

// Wapiti is the contained Wapiti active web scanner adapter.
type Wapiti struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Wapiti) Name() string                     { return "wapiti" }
func (Wapiti) Needs() []string                  { return nil }
func (Wapiti) Determinism() capture.Determinism { return capture.BestEffort }

func (w Wapiti) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "wapiti", ToolPath: w.ToolPath, Binaries: []string{"wapiti"},
		PrefixArgs: w.PrefixArgs, Timeout: toolTimeout(w.Timeout, maxToolTimeout),
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			seconds := secondsAtLeastOne(toolTimeout(w.Timeout, maxToolTimeout) / 2)
			return []string{
				"-u", toolOrigin(scheme, host, port),
				"--format", "json", "--output", "wapiti.json",
				"--flush-session", "--no-bugreport",
				"--max-scan-time", strconv.Itoa(seconds),
				"--scope", "url",
				"-m", "sql,file,exec,xss,ssrf",
				"--tasks", strconv.Itoa(concurrencyAtMost(in.Concurrency, 8)),
				"--level", "1",
			}
		},
		OutputFile: "wapiti.json",
		Validate: func(data []byte) error {
			_, err := toolout.ParseWapiti(data)
			return err
		},
	})
}

// Nmap is the contained active target-scoped port scan adapter. It scans only
// the origin host and origin port, relayed through the policy enforcement.
type Nmap struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (Nmap) Name() string                     { return "nmap" }
func (Nmap) Needs() []string                  { return nil }
func (Nmap) Determinism() capture.Determinism { return capture.BestEffort }

func (n Nmap) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	return runWebTool(ctx, in, webToolSpec{
		Name: "nmap", ToolPath: n.ToolPath, Binaries: []string{"nmap"},
		PrefixArgs: n.PrefixArgs, Timeout: toolTimeout(n.Timeout, defaultWebToolTimeout),
		Args: func(dir, scheme, host string, port int, paths []string) []string {
			timeout := in.Timeout
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			rate := perSecondRate(in.RatePerMinute)
			if rate < 1 {
				rate = 1
			}
			hostArg := host
			if u, err := url.Parse(toolOrigin(scheme, host, port)); err == nil {
				hostArg = u.Hostname()
			}
			return []string{
				"-Pn", "-n", "-sT", "-sV", "--version-light",
				"-p", strconv.Itoa(port),
				"--max-rate", strconv.Itoa(rate),
				"--max-retries", "0",
				"--host-timeout", strconv.Itoa(secondsAtLeastOne(timeout)) + "s",
				"-oX", "-", hostArg,
			}
		},
		Validate: func(data []byte) error {
			_, err := toolout.ParseNmap(data)
			return err
		},
	})
}

func writeToolFile(dir, name, content string) error {
	if name != "targets.txt" && name != "wordlist.txt" &&
		name != "nyx-baseline.yaml" && name != "nyx_rules.yar" && name != "nyx-frida.js" {
		return fmt.Errorf("unexpected work file %q", name)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		return err
	}
	return nil
}
