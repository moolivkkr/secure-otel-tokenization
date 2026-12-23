//go:build !linux && !darwin

package agentid

import "errors"

func systemBootID() (string, error) {
	return "", errors.New("agentid: no boot id source on this OS; set Config.BootID (identity-agent --boot-id)")
}
