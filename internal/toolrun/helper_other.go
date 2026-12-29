//go:build !linux

package toolrun

// MaybeHelper is a no-op on platforms without the Linux containment helper.
func MaybeHelper(args []string) (handled bool, code int) {
	return false, 0
}
