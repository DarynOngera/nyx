package capturer

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nyx/internal/capture"
	"nyx/internal/target"
	"nyx/internal/toolrun"
)

const (
	maxToolOutputBytes = 16 << 20
	maxToolStderrBytes = 256 << 10
	httpXTimeout       = 2 * time.Minute
	testSSLTimeout     = 5 * time.Minute
	maxToolTimeout     = 10 * time.Minute
)

// toolRequestPaths returns the fixed request path list for external web tools.
// It is the same path set used by core HTTP capture, with additional checks so
// a path cannot inject extra URL list lines or a non-origin URL.
func toolRequestPaths(in capture.Input) []string {
	sc := in.Scope
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !safeToolPath(p) || seen[p] || isTemplatedPath(p) || excludedPath(p, sc.Exclude) {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add("/")
	for _, p := range sc.Paths {
		add(p)
	}
	return out
}

func safeToolPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for _, r := range p {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func toolWebOrigin(in capture.Input, name string, requireHTTPS bool) (scheme, host string, port int, err error) {
	if in.Target.Kind != target.KindWeb {
		return "", "", 0, fmt.Errorf("%s: requires web target", name)
	}
	if in.Scope == nil || !in.Scope.Active {
		return "", "", 0, fmt.Errorf("%s: requires scope active: true", name)
	}
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return "", "", 0, fmt.Errorf("%s: invalid origin: %w", name, err)
	}
	scheme = u.Scheme
	if scheme != "http" && scheme != "https" {
		return "", "", 0, fmt.Errorf("%s: unsupported origin scheme %q", name, scheme)
	}
	if requireHTTPS && scheme != "https" {
		return "", "", 0, fmt.Errorf("%s: requires https origin", name)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", 0, fmt.Errorf("%s: origin has no host", name)
	}
	port = 80
	if scheme == "https" {
		port = 443
	}
	if ps := u.Port(); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", 0, fmt.Errorf("%s: invalid port in origin", name)
		}
		port = p
	}
	return scheme, host, port, nil
}

func resolveToolPath(configured, name string, fallbacks ...string) (string, error) {
	if configured != "" {
		p, err := exec.LookPath(configured)
		if err != nil {
			return "", fmt.Errorf("%s: tool %q not found: %w", name, configured, err)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", fmt.Errorf("%s: tool path: %w", name, err)
		}
		return abs, nil
	}
	var tried []string
	for _, cand := range append([]string{name}, fallbacks...) {
		tried = append(tried, cand)
		p, err := exec.LookPath(cand)
		if err == nil {
			abs, aerr := filepath.Abs(p)
			if aerr != nil {
				return "", fmt.Errorf("%s: tool path: %w", name, aerr)
			}
			return abs, nil
		}
	}
	return "", fmt.Errorf("%s: executable not found in PATH (tried %s)", name, strings.Join(tried, ", "))
}

func toolTimeout(configured, fallback time.Duration) time.Duration {
	t := configured
	if t <= 0 {
		t = fallback
	}
	if t > maxToolTimeout {
		t = maxToolTimeout
	}
	if t <= 0 {
		t = time.Minute
	}
	return t
}

func toolFailureNote(name string, res toolrun.Result) string {
	var parts []string
	if res.TimedOut {
		parts = append(parts, "tool timed out")
	}
	if res.ExitCode != 0 && !res.TimedOut {
		parts = append(parts, fmt.Sprintf("tool exited with code %d", res.ExitCode))
	}
	if len(res.Stderr) > 0 {
		parts = append(parts, "stderr: "+sanitizeToolNote(string(res.Stderr), 256))
	}
	if len(parts) == 0 {
		parts = append(parts, "tool failed")
	}
	return name + ": " + strings.Join(parts, "; ")
}

func sanitizeToolNote(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func withToolWorkDir(name string, fn func(dir string) (*capture.Record, error)) (rec *capture.Record, retErr error) {
	dir, err := os.MkdirTemp("", "nyx-"+name+"-")
	if err != nil {
		return nil, fmt.Errorf("%s: workdir: %w", name, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		rerr := os.RemoveAll(dir)
		return nil, fmt.Errorf("%s: workdir mode: %w", name, errors.Join(err, rerr))
	}
	rec, retErr = fn(dir)
	if rerr := os.RemoveAll(dir); rerr != nil {
		retErr = errors.Join(retErr, fmt.Errorf("%s: cleanup workdir: %w", name, rerr))
	}
	if retErr != nil {
		return nil, retErr
	}
	return rec, nil
}

func concatenateNotes(notes ...string) string {
	var out []string
	for _, n := range notes {
		if n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, "; ")
}
