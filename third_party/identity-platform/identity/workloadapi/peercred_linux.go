//go:build linux

package workloadapi

import "golang.org/x/sys/unix"

func sysPeerCred(fd int) (PeerCred, error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return PeerCred{}, err
	}
	return PeerCred{PID: int(u.Pid), UID: int(u.Uid), GIDs: []int{int(u.Gid)}}, nil
}
