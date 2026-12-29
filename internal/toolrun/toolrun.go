package toolrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nyx/internal/netbound"
)

const (
	// HelperArg is the hidden subcommand used to start the namespace helper.
	HelperArg = "__tool-runner"

	defaultTimeout     = 5 * time.Minute
	defaultStdoutLimit = 64 << 20
	defaultStderrLimit = 1 << 20
	maxConfigBytes     = 1 << 20
	maxRelayConns      = 64
)

// Spec describes one contained external tool invocation.
type Spec struct {
	ToolPath      string
	Args          []string
	Env           []string
	WorkDir       string
	TargetHost    string
	TargetPort    int
	Timeout       time.Duration
	RatePerMinute int
	Policy        *netbound.Policy
	StdoutLimit   int64
	StderrLimit   int64
}

// Result is the captured, bounded result of an external tool invocation.
// A non-zero ExitCode or TimedOut bit is reported to the adapter rather than
// treated as a transport failure, so adapters can preserve partial output.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	TimedOut bool
}

type helperConfig struct {
	ListenAddr    string   `json:"listen_addr,omitempty"`
	RelaySocket   string   `json:"relay_socket,omitempty"`
	TargetHost    string   `json:"target_host,omitempty"`
	LoopbackAddrs []string `json:"loopback_addrs,omitempty"`
	CPUSeconds    int      `json:"cpu_seconds,omitempty"`
	WorkDir       string   `json:"work_dir"`
	ToolPath      string   `json:"tool_path"`
	ToolArgs      []string `json:"tool_args"`
	Env           []string `json:"env"`
	Hosts         string   `json:"hosts"`
	ResolvConf    string   `json:"resolv_conf"`
}

// EnvFor returns the sanitized environment handed to an external tool.
// The tool receives an isolated HOME/TMPDIR inside workDir and no secrets.
func EnvFor(workDir string) []string {
	env := []string{
		"HOME=" + workDir,
		"TMPDIR=" + workDir,
		"XDG_CONFIG_HOME=" + workDir,
		"XDG_CACHE_HOME=" + workDir,
		"LANG=C",
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
	}
	if p, ok := os.LookupEnv("PATH"); ok {
		env = append(env, "PATH="+p)
	}
	return env
}

// Run executes the tool inside user, network and mount namespaces. All target
// TCP traffic is relayed through the parent process, where the resolved
// address is checked against policy, the target host is enforced, and the
// per-connection rate limit is applied.
func Run(ctx context.Context, spec Spec) (result Result, retErr error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if spec.ToolPath == "" {
		return result, errors.New("toolrun: tool path empty")
	}
	if spec.Timeout <= 0 {
		spec.Timeout = defaultTimeout
	}
	if spec.StdoutLimit <= 0 {
		spec.StdoutLimit = defaultStdoutLimit
	}
	if spec.StderrLimit <= 0 {
		spec.StderrLimit = defaultStderrLimit
	}
	if spec.WorkDir == "" {
		dir, err := os.MkdirTemp("", "nyx-tool-")
		if err != nil {
			return result, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			rerr := os.RemoveAll(dir)
			return result, errors.Join(err, rerr)
		}
		spec.WorkDir = dir
		defer func() {
			// WorkDir was created here; remove it even on error paths.
			if rerr := os.RemoveAll(dir); rerr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("toolrun: cleanup workdir: %w", rerr))
			}
		}()
	}

	self, err := os.Executable()
	if err != nil {
		return result, err
	}

	// Build the containment mapping. Only the target host is mapped inside the
	// network namespace; every other hostname fails to resolve or route.
	listenAddr := ""
	var loopbackAddrs []string
	hosts := "127.0.0.1 localhost\n::1 localhost\n"
	if spec.TargetHost != "" && spec.TargetPort > 0 {
		if spec.Policy == nil {
			return result, errors.New("toolrun: no network policy")
		}
		if !validTargetHost(spec.TargetHost) {
			return result, errors.New("toolrun: invalid target host")
		}
		if spec.TargetPort < 1 || spec.TargetPort > 65535 {
			return result, fmt.Errorf("toolrun: invalid target port %d", spec.TargetPort)
		}
		if addr, perr := netip.ParseAddr(spec.TargetHost); perr == nil {
			addr = addr.Unmap()
			if !addr.IsLoopback() {
				// Assign the literal target address to lo inside the private
				// network namespace so the tool can reach the relay listener.
				loopbackAddrs = append(loopbackAddrs, addr.String())
			}
			listenAddr = net.JoinHostPort(addr.String(), strconv.Itoa(spec.TargetPort))
		} else {
			listenAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(spec.TargetPort))
			hosts += "127.0.0.1 " + spec.TargetHost + "\n"
		}
	}

	relaySocket := ""
	var relay *relayServer
	if listenAddr != "" {
		sockDir, derr := os.MkdirTemp("", "nyx-sock-")
		if derr != nil {
			return result, derr
		}
		if cerr := os.Chmod(sockDir, 0o700); cerr != nil {
			rerr := os.RemoveAll(sockDir)
			return result, errors.Join(cerr, rerr)
		}
		relaySocket = filepath.Join(sockDir, "relay.sock")
		ln, lerr := net.Listen("unix", relaySocket)
		if lerr != nil {
			rerr := os.RemoveAll(sockDir)
			return result, errors.Join(lerr, rerr)
		}
		if cerr := os.Chmod(relaySocket, 0o600); cerr != nil {
			lerr := ln.Close()
			rerr := os.RemoveAll(sockDir)
			return result, errors.Join(cerr, lerr, rerr)
		}
		relay = newRelayServer(ln, spec, ctx)
		relay.Start()
		defer func() {
			relay.Stop()
			if rerr := os.RemoveAll(sockDir); rerr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("toolrun: cleanup relay socket dir: %w", rerr))
			}
		}()
	}

	cpuSeconds := int(spec.Timeout/time.Second) + 5
	if cpuSeconds < 5 {
		cpuSeconds = 5
	}
	if cpuSeconds > 3600 {
		cpuSeconds = 3600
	}
	cfg := helperConfig{
		ListenAddr:    listenAddr,
		RelaySocket:   relaySocket,
		TargetHost:    spec.TargetHost,
		LoopbackAddrs: loopbackAddrs,
		CPUSeconds:    cpuSeconds,
		WorkDir:       spec.WorkDir,
		ToolPath:      spec.ToolPath,
		ToolArgs:      spec.Args,
		Env:           spec.Env,
		Hosts:         hosts,
		ResolvConf:    "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return result, err
	}
	if len(cfgBytes) > maxConfigBytes {
		return result, errors.New("toolrun: helper config too large")
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return result, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		cerr := errors.Join(stdoutR.Close(), stdoutW.Close())
		return result, errors.Join(err, cerr)
	}
	defer func() {
		retErr = errors.Join(retErr, stdoutR.Close(), stderrR.Close())
	}()

	cmd := exec.Command(self, HelperArg)
	cmd.Stdin = bytes.NewReader(cfgBytes)
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.Env = minimalHelperEnv(spec.WorkDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Geteuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getegid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Setpgid:                    true,
	}

	if err := cmd.Start(); err != nil {
		cerr := errors.Join(stdoutW.Close(), stderrW.Close())
		return result, errors.Join(fmt.Errorf("toolrun: start contained helper: %w", err), cerr)
	}
	if err := stdoutW.Close(); err != nil {
		killGroup(cmd.Process.Pid)
		cerr := errors.Join(stderrW.Close(), cmd.Wait())
		return result, errors.Join(fmt.Errorf("toolrun: close stdout pipe: %w", err), cerr)
	}
	if err := stderrW.Close(); err != nil {
		killGroup(cmd.Process.Pid)
		werr := cmd.Wait()
		return result, errors.Join(fmt.Errorf("toolrun: close stderr pipe: %w", err), werr)
	}

	var killOnce sync.Once
	kill := func() {
		killOnce.Do(func() { killGroup(cmd.Process.Pid) })
	}

	type readResult struct {
		data     []byte
		overflow bool
		err      error
	}
	outCh := make(chan readResult, 1)
	errCh := make(chan readResult, 1)
	go func() {
		data, overflow, rerr := readBounded(stdoutR, spec.StdoutLimit)
		if overflow {
			kill()
		}
		outCh <- readResult{data: data, overflow: overflow, err: rerr}
	}()
	go func() {
		data, overflow, rerr := readBounded(stderrR, spec.StderrLimit)
		if overflow {
			kill()
		}
		errCh <- readResult{data: data, overflow: overflow, err: rerr}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	var waitErr error
	var outRes, errRes readResult
	waitDone, outDone, errDone := false, false, false
	timedOut, canceled := false, false
	timerDone := false

	for !waitDone || !outDone || !errDone {
		var doneCh <-chan struct{}
		if !timerDone {
			doneCh = runCtx.Done()
		}
		select {
		case waitErr = <-waitCh:
			waitDone = true
		case outRes = <-outCh:
			outDone = true
		case errRes = <-errCh:
			errDone = true
		case <-doneCh:
			timerDone = true
			if ctx.Err() != nil {
				canceled = true
			} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				timedOut = true
			}
			kill()
		}
	}
	result.Stdout = outRes.data
	result.Stderr = errRes.data

	if relay != nil {
		if rerr := relay.StopAndWait(); rerr != nil && !canceled && !timedOut {
			return result, rerr
		}
	}

	if outRes.err != nil {
		return result, fmt.Errorf("toolrun: read stdout: %w", outRes.err)
	}
	if errRes.err != nil {
		return result, fmt.Errorf("toolrun: read stderr: %w", errRes.err)
	}
	if outRes.overflow {
		return result, fmt.Errorf("toolrun: stdout exceeded %d-byte limit", spec.StdoutLimit)
	}
	if errRes.overflow {
		return result, fmt.Errorf("toolrun: stderr exceeded %d-byte limit", spec.StderrLimit)
	}
	if canceled {
		return result, ctx.Err()
	}
	if timedOut {
		result.TimedOut = true
		return result, nil
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			ws, ok := ee.Sys().(syscall.WaitStatus)
			if ok && ws.Signaled() {
				result.ExitCode = 128 + int(ws.Signal())
			} else {
				result.ExitCode = ee.ExitCode()
			}
			return result, nil
		}
		return result, waitErr
	}
	return result, nil
}

func validTargetHost(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	if strings.ContainsAny(host, "/\\[]*:?#@") {
		return false
	}
	for _, r := range host {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func minimalHelperEnv(workDir string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + workDir,
		"TMPDIR=" + workDir,
		"LANG=C",
		"LC_ALL=C",
		"TZ=UTC",
	}
}

func readBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 32*1024)
	var total int64
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			total += int64(n)
			if total > limit {
				remain := limit - int64(buf.Len())
				if remain > 0 {
					buf.Write(tmp[:minInt(n, int(remain))])
				}
				return buf.Bytes(), true, nil
			}
			buf.Write(tmp[:n])
		}
		if err == io.EOF {
			return buf.Bytes(), false, nil
		}
		if err != nil {
			return buf.Bytes(), false, err
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func killGroup(pid int) {
	if pid <= 0 {
		return
	}
	// Negative PID targets the helper's process group, including the tool.
	syscall.Kill(-pid, syscall.SIGKILL)
	syscall.Kill(pid, syscall.SIGKILL)
}

// relayServer accepts connections from the namespace helper and forwards them
// to the real target only after policy and rate checks.
type relayServer struct {
	ln      net.Listener
	spec    Spec
	ctx     context.Context
	cancel  context.CancelFunc
	limiter *connLimiter
	sem     chan struct{}

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	stopped  bool
	stopOnce sync.Once
	acceptCh chan error
}

func newRelayServer(ln net.Listener, spec Spec, parent context.Context) *relayServer {
	ctx, cancel := context.WithCancel(parent)
	r := &relayServer{
		ln:       ln,
		spec:     spec,
		ctx:      ctx,
		cancel:   cancel,
		sem:      make(chan struct{}, maxRelayConns),
		conns:    map[net.Conn]struct{}{},
		acceptCh: make(chan error, 1),
	}
	if spec.RatePerMinute > 0 {
		r.limiter = newConnLimiter(spec.RatePerMinute)
	}
	return r
}

func (r *relayServer) Start() {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, err := r.ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					select {
					case r.acceptCh <- err:
					default:
					}
				}
				return
			}
			select {
			case r.sem <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			r.track(conn)
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer func() {
					<-r.sem
					r.untrack(c)
					c.Close()
				}()
				r.handle(c)
			}(conn)
		}
	}()
}

func (r *relayServer) handle(conn net.Conn) {
	if r.limiter != nil {
		if err := r.limiter.Wait(r.ctx); err != nil {
			return
		}
	}
	dialer := r.spec.Policy.Dialer()
	timeout := r.spec.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	dialer.Timeout = timeout
	dialAddr := net.JoinHostPort(r.spec.TargetHost, strconv.Itoa(r.spec.TargetPort))
	target, err := dialer.DialContext(r.ctx, "tcp", dialAddr)
	if err != nil {
		return
	}
	r.track(target)
	defer func() {
		r.untrack(target)
		target.Close()
	}()
	relayConns(conn, target)
}

func (r *relayServer) track(c net.Conn) {
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
}

func (r *relayServer) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *relayServer) Stop() {
	r.stopOnce.Do(func() {
		r.stopped = true
		r.cancel()
		r.ln.Close()
		if r.limiter != nil {
			r.limiter.Stop()
		}
		r.mu.Lock()
		conns := make([]net.Conn, 0, len(r.conns))
		for c := range r.conns {
			conns = append(conns, c)
		}
		r.mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
}

func (r *relayServer) StopAndWait() error {
	r.Stop()
	r.wg.Wait()
	select {
	case err := <-r.acceptCh:
		return fmt.Errorf("toolrun: relay accept: %w", err)
	default:
		return nil
	}
}

func relayConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	<-done
}

type connLimiter struct {
	ticker *time.Ticker
	ticks  <-chan time.Time
}

func newConnLimiter(perMinute int) *connLimiter {
	interval := time.Minute / time.Duration(perMinute)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	t := time.NewTicker(interval)
	return &connLimiter{ticker: t, ticks: t.C}
}

func (l *connLimiter) Wait(ctx context.Context) error {
	if l == nil || l.ticks == nil {
		return nil
	}
	select {
	case <-l.ticks:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *connLimiter) Stop() {
	if l != nil && l.ticker != nil {
		l.ticker.Stop()
	}
}
