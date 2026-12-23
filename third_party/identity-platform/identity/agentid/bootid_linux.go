package agentid

import (
	"errors"
	"os"
	"strings"
)

func systemBootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if id == "" {
		return "", errors.New("agentid: empty boot_id")
	}
	return id, nil
}
