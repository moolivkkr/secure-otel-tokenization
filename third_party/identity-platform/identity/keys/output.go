package keys

import (
	"errors"
	"fmt"
	"log/slog"
)

var (
	// ErrNotMemoryBacked: the directory is on a disk filesystem.
	ErrNotMemoryBacked = errors.New("keys: directory is not memory-backed (tmpfs/ramfs)")
	// ErrUnverifiable: memory backing cannot be proven on this OS (only Linux statfs is supported).
	ErrUnverifiable = errors.New("keys: memory backing cannot be verified on this OS")
)

// CheckMemoryBacked returns nil only when dir is on tmpfs or ramfs (Linux statfs f_type). Off Linux it
// returns ErrUnverifiable.
func CheckMemoryBacked(dir string) error { return checkMemoryBacked(dir) }

// FileOutput is the opt-in file delivery of a workload key (for consumers that can only read files, e.g.
// the OpenTelemetry collector's cert_file/key_file). The default delivery is the Workload API; a file
// output must be requested explicitly and its directory must be memory-backed.
type FileOutput struct {
	Dir string
	GID int // group for the files (-1: unchanged)
	// AllowNonMemory accepts a directory that is not proven memory-backed (development only, e.g. macOS).
	// The acceptance is logged at warn level on every Check.
	AllowNonMemory bool
	Logger         *slog.Logger
}

// Check refuses a directory that is not memory-backed unless AllowNonMemory is set. Callers run it
// before every write (a remount between writes is caught).
func (o FileOutput) Check() error {
	if o.Dir == "" {
		return errors.New("keys: file output directory not set")
	}
	err := CheckMemoryBacked(o.Dir)
	if err == nil {
		return nil
	}
	if !o.AllowNonMemory {
		return fmt.Errorf("refusing to write private keys to %s: %w", o.Dir, err)
	}
	if o.Logger != nil {
		o.Logger.Warn("keys: writing private keys to a directory that is not proven memory-backed (development only)",
			"dir", o.Dir, "error", err.Error())
	}
	return nil
}
