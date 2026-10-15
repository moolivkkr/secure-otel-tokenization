package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// Registry stores wrapped data keys by id, in memory with an append-only JSONL file. Wrapped
// keys are safe at rest: only the reveal private key opens them.
type Registry struct {
	mu   sync.RWMutex
	deks map[string]tokencrypto.WrappedDEK
	file *os.File
}

func OpenRegistry(path string) (*Registry, error) {
	r := &Registry{deks: map[string]tokencrypto.WrappedDEK{}}
	if path == "" {
		return r, nil
	}
	f, err := os.Open(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var w tokencrypto.WrappedDEK
			if err := json.Unmarshal(sc.Bytes(), &w); err != nil {
				f.Close()
				return nil, fmt.Errorf("registry %s: %w", path, err)
			}
			r.deks[w.ID] = w
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if r.file, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		return nil, err
	}
	return r, nil
}

// Put stores w. Re-registering the same id with the same content is a no-op (agents retry);
// a different key under an existing id is rejected.
func (r *Registry) Put(w tokencrypto.WrappedDEK) (created bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.deks[w.ID]; ok {
		if string(old.Wrapped) != string(w.Wrapped) || old.Class != w.Class || old.Version != w.Version {
			return false, errors.New("data key id already registered with different content")
		}
		return false, nil
	}
	if r.file != nil {
		line, err := json.Marshal(w)
		if err != nil {
			return false, err
		}
		if _, err := r.file.Write(append(line, '\n')); err != nil {
			return false, err
		}
	}
	r.deks[w.ID] = w
	return true, nil
}

func (r *Registry) Get(id string) (tokencrypto.WrappedDEK, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	w, ok := r.deks[id]
	return w, ok
}

func (r *Registry) Close() error {
	if r.file != nil {
		return r.file.Close()
	}
	return nil
}
