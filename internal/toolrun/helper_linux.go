//go:build linux

package toolrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// MaybeHelper dispatches the hidden namespace helper subcommand. It returns
// handled=false for ordinary CLI invocations.
func MaybeHelper(args []string) (handled bool, code int) {
	if len(args) > 0 && args[0] == HelperArg {
		return true, helperMain(os.Stdin, os.Stdout, os.Stderr)
	}
	return false, 0
}

func helperMain(stdin io.Reader, stdout, stderr io.Writer) int {
	cfgBytes, err := io.ReadAll(io.LimitReader(stdin, maxConfigBytes+1))
	if err != nil {
		fmt.Fprintln(stderr, "toolrun helper: read config:", err)
		return 125
	}
	if len(cfgBytes) > maxConfigBytes {
		fmt.Fprintln(stderr, "toolrun helper: config too large")
		return 125
	}
	var cfg helperConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		fmt.Fprintln(stderr, "toolrun helper: decode config:", err)
		return 125
	}
	if cfg.WorkDir == "" || cfg.ToolPath == "" {
		fmt.Fprintln(stderr, "toolrun helper: incomplete config")
		return 125
	}
	if err := setupContainment(&cfg); err != nil {
		fmt.Fprintln(stderr, "toolrun helper: containment:", err)
		return 125
	}
	if err := applyToolLimits(cfg.CPUSeconds); err != nil {
		fmt.Fprintln(stderr, "toolrun helper: limits:", err)
		return 125
	}

	var ln net.Listener
	if cfg.ListenAddr != "" {
		ln, err = net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			fmt.Fprintln(stderr, "toolrun helper: listen:", err)
			return 125
		}
		go acceptToolConnections(ln, cfg.RelaySocket)
	}

	devnull, err := os.Open(os.DevNull)
	if err != nil {
		fmt.Fprintln(stderr, "toolrun helper: open /dev/null:", err)
		return 125
	}
	cmd := exec.Command(cfg.ToolPath, cfg.ToolArgs...)
	cmd.Dir = cfg.WorkDir
	cmd.Env = cfg.Env
	cmd.Stdin = devnull
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		cerr := devnull.Close()
		fmt.Fprintln(stderr, "toolrun helper: start tool:", errors.Join(err, cerr))
		return 125
	}
	if cerr := devnull.Close(); cerr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		fmt.Fprintln(stderr, "toolrun helper: close /dev/null:", cerr)
		return 125
	}
	waitErr := cmd.Wait()
	if ln != nil {
		if cerr := ln.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			fmt.Fprintln(stderr, "toolrun helper: close listener:", cerr)
		}
	}
	if waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if code := ee.ExitCode(); code >= 0 {
			return code
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return 1
	}
	fmt.Fprintln(stderr, "toolrun helper: wait tool:", waitErr)
	return 125
}

func setupContainment(cfg *helperConfig) error {
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mount namespace private: %w", err)
	}
	hostsPath, err := writePrivateFile(cfg.WorkDir, ".nyx-hosts", cfg.Hosts)
	if err != nil {
		return err
	}
	if err := syscall.Mount(hostsPath, "/etc/hosts", "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind hosts: %w", err)
	}
	resolvPath, err := writePrivateFile(cfg.WorkDir, ".nyx-resolv.conf", cfg.ResolvConf)
	if err != nil {
		return err
	}
	resolvTarget := "/etc/resolv.conf"
	if resolved, lerr := filepath.EvalSymlinks(resolvTarget); lerr == nil {
		resolvTarget = resolved
	}
	if err := syscall.Mount(resolvPath, resolvTarget, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind resolv.conf: %w", err)
	}
	if err := bringUpLoopback(); err != nil {
		return fmt.Errorf("loopback: %w", err)
	}
	for _, raw := range cfg.LoopbackAddrs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("loopback address %q: %w", raw, err)
		}
		suffix := "/32"
		if addr.Is6() {
			suffix = "/128"
		}
		out, ierr := exec.Command("ip", "addr", "add", addr.String()+suffix, "dev", "lo").CombinedOutput()
		if ierr != nil {
			return fmt.Errorf("add loopback address %s: %w: %s", addr, ierr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func applyToolLimits(cpuSeconds int) error {
	if cpuSeconds <= 0 {
		cpuSeconds = 30
	}
	if cpuSeconds > 3600 {
		cpuSeconds = 3600
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: uint64(cpuSeconds), Max: uint64(cpuSeconds)}); err != nil {
		return fmt.Errorf("RLIMIT_CPU: %w", err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("RLIMIT_CORE: %w", err)
	}
	const maxFileBytes = 128 << 20
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: maxFileBytes, Max: maxFileBytes}); err != nil {
		return fmt.Errorf("RLIMIT_FSIZE: %w", err)
	}
	const maxOpenFiles = 256
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: maxOpenFiles, Max: maxOpenFiles}); err != nil {
		return fmt.Errorf("RLIMIT_NOFILE: %w", err)
	}
	const maxProcesses = 8192
	const rlimitNproc = 6 // RLIMIT_NPROC, not exported by syscall on Linux
	if err := syscall.Setrlimit(rlimitNproc, &syscall.Rlimit{Cur: maxProcesses, Max: maxProcesses}); err != nil {
		return fmt.Errorf("RLIMIT_NPROC: %w", err)
	}
	return nil
}

func writePrivateFile(dir, name, content string) (string, error) {
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

type ifreqFlags struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte
}

func bringUpLoopback() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var ifr ifreqFlags
	copy(ifr.Name[:], "lo")
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return errno
	}
	ifr.Flags |= syscall.IFF_UP | syscall.IFF_RUNNING
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.SIOCSIFFLAGS), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return errno
	}
	return nil
}

func acceptToolConnections(ln net.Listener, relaySocket string) {
	sem := make(chan struct{}, maxRelayConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() {
				<-sem
				_ = c.Close()
			}()
			upstream, derr := net.Dial("unix", relaySocket)
			if derr != nil {
				return
			}
			defer upstream.Close()
			relayConns(c, upstream)
		}(conn)
	}
}
