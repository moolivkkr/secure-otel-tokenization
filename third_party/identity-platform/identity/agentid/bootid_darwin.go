package agentid

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func systemBootID() (string, error) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return "", fmt.Errorf("agentid: sysctl kern.boottime: %w", err)
	}
	return fmt.Sprintf("darwin-boottime-%d.%06d", tv.Sec, tv.Usec), nil
}
