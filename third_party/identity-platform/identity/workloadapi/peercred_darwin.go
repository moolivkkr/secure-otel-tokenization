//go:build darwin

package workloadapi

import "golang.org/x/sys/unix"

func sysPeerCred(fd int) (PeerCred, error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return PeerCred{}, err
	}
	c := PeerCred{UID: int(x.Uid)}
	for i := 0; i < int(x.Ngroups) && i < len(x.Groups); i++ {
		c.GIDs = append(c.GIDs, int(x.Groups[i]))
	}
	if pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID); err == nil {
		c.PID = pid
	}
	return c, nil
}
