package workloadapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"

	"google.golang.org/grpc/credentials"
)

// PeerCred is the kernel-reported identity of the process on the other end of the Unix socket.
type PeerCred struct {
	PID  int // 0 when the platform does not report it
	UID  int
	GIDs []int // primary group first; Linux SO_PEERCRED reports only the primary group
}

func (c PeerCred) String() string {
	return "pid=" + strconv.Itoa(c.PID) + " uid=" + strconv.Itoa(c.UID) + " gids=" + fmt.Sprint(c.GIDs)
}

// AuthInfo is the credentials.AuthInfo the server attaches to every connection.
type AuthInfo struct {
	credentials.CommonAuthInfo
	Cred PeerCred
}

// AuthType implements credentials.AuthInfo.
func (AuthInfo) AuthType() string { return "unix-peercred" }

// errPeerCredUnsupported is returned on platforms without a peer credential syscall (fail closed).
var errPeerCredUnsupported = errors.New("workloadapi: peer credentials are not supported on this platform")

// peerCredOf reads the peer credentials of a Unix socket connection (peercred_<os>.go).
func peerCredOf(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var cred PeerCred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = sysPeerCred(int(fd)) }); err != nil {
		return PeerCred{}, err
	}
	return cred, credErr
}

// peerCreds is server-side transport "security" for a Unix socket: the handshake does not change the
// bytes on the wire (clients use insecure credentials, as every Workload API client does); it only
// records the peer credentials so the interceptors can authorize the caller.
type peerCreds struct{}

func (peerCreds) ServerHandshake(c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil, nil, fmt.Errorf("workloadapi: %T is not a Unix socket connection", c)
	}
	cred, err := peerCredOf(uc)
	if err != nil {
		return nil, nil, fmt.Errorf("workloadapi: peer credentials: %w", err)
	}
	return c, AuthInfo{CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.NoSecurity}, Cred: cred}, nil
}

func (peerCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("workloadapi: peerCreds is server-only")
}

func (peerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-peercred"}
}

func (p peerCreds) Clone() credentials.TransportCredentials { return p }

func (peerCreds) OverrideServerName(string) error { return nil }

// Allowlist authorizes callers by uid or by any of their groups.
type Allowlist struct {
	UIDs, GIDs []int
}

// Empty reports whether nothing is allowed.
func (a Allowlist) Empty() bool { return len(a.UIDs) == 0 && len(a.GIDs) == 0 }

// Allows reports whether c's uid or one of its groups is listed.
func (a Allowlist) Allows(c PeerCred) bool {
	if slices.Contains(a.UIDs, c.UID) {
		return true
	}
	for _, g := range c.GIDs {
		if slices.Contains(a.GIDs, g) {
			return true
		}
	}
	return false
}
