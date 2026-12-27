//go:build !linux

package worker

func setLimits() error { return nil }
