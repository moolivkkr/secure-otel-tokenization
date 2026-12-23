//go:build !linux

package keys

import "fmt"

func checkMemoryBacked(dir string) error {
	return fmt.Errorf("%w: %s", ErrUnverifiable, dir)
}
