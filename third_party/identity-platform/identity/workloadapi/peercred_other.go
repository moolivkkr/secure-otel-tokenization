//go:build !linux && !darwin

package workloadapi

func sysPeerCred(int) (PeerCred, error) { return PeerCred{}, errPeerCredUnsupported }
