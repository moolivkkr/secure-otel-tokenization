//go:build linux

package keys

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func checkMemoryBacked(dir string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs %s: %w", dir, err)
	}
	switch uint64(st.Type) {
	case uint64(unix.TMPFS_MAGIC), uint64(unix.RAMFS_MAGIC):
		return nil
	}
	return fmt.Errorf("%w: %s has f_type %#x", ErrNotMemoryBacked, dir, st.Type)
}
