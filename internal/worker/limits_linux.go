//go:build linux

package worker

import "syscall"

func setLimits() error {
	cpu := &syscall.Rlimit{Cur: 30, Max: 30}
	if err := syscall.Setrlimit(syscall.RLIMIT_CPU, cpu); err != nil {
		return err
	}
	data := &syscall.Rlimit{Cur: 1 << 30, Max: 1 << 30}
	if err := syscall.Setrlimit(syscall.RLIMIT_DATA, data); err != nil {
		return err
	}
	return nil
}
