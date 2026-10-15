package tokencrypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"fmt"
	"sync"
	"time"
)

// Sealer tokenizes values on the agent. It implements the pattern engine's Tokenizer.
type Sealer struct {
	keys     KeyProvider
	producer string        // machine identity recorded with each DEK (Athenz principal later)
	rotate   time.Duration // DEK lifetime
	now      func() time.Time

	mu      sync.Mutex
	current map[string]*dek // per class
	pending []WrappedDEK    // registered asynchronously; safe to hold, only the reveal key opens it
	wake    chan struct{}
	stop    chan struct{}
	done    chan struct{}
}

type dek struct {
	id      string
	keys    *ClassKeys
	aead    cipher.AEAD
	created time.Time
}

// NewSealer returns a Sealer. Call Start to begin DEK registration and Close to stop it.
func NewSealer(keys KeyProvider, producer string, rotate time.Duration) *Sealer {
	return &Sealer{
		keys: keys, producer: producer, rotate: rotate, now: time.Now,
		current: map[string]*dek{}, wake: make(chan struct{}, 1),
	}
}

// Start runs the background registration loop. Registration failures are retried with backoff;
// tokens remain valid meanwhile and become revealable once their DEK is registered.
func (s *Sealer) Start() {
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	go s.registerLoop()
}

// Close stops registration after one final attempt.
func (s *Sealer) Close(ctx context.Context) error {
	if s.stop == nil {
		return nil
	}
	close(s.stop)
	<-s.done
	if n := s.flush(ctx); n > 0 {
		return fmt.Errorf("%d data keys were never registered; their tokens cannot be revealed", n)
	}
	return nil
}

// Pending reports how many DEKs await registration.
func (s *Sealer) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// Tokenize implements patternengine.Tokenizer.
func (s *Sealer) Tokenize(_, class, value string) (string, error) {
	d, err := s.dekFor(class)
	if err != nil {
		return "", err
	}
	index := Index(d.keys.IndexKey, class, value)
	aad := header(class, d.keys.Version, index, d.id)
	buf := make([]byte, nonceBytes, nonceBytes+len(value)+d.aead.Overhead())
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	buf = d.aead.Seal(buf, buf[:nonceBytes], []byte(value), []byte(aad))
	return aad + "." + b64.EncodeToString(buf) + Terminator, nil
}

func (s *Sealer) dekFor(class string) (*dek, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.current[class]; d != nil && s.now().Sub(d.created) < s.rotate {
		return d, nil
	}
	keys, err := s.keys.ClassKeys(context.Background(), class)
	if err != nil {
		return nil, fmt.Errorf("class %s keys: %w", class, err)
	}
	d, w, err := newDEK(keys, s.producer, s.now())
	if err != nil {
		return nil, err
	}
	s.current[class] = d
	s.pending = append(s.pending, w)
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return d, nil
}

func newDEK(keys *ClassKeys, producer string, now time.Time) (*dek, WrappedDEK, error) {
	raw := make([]byte, dekKeyBytes+dekIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, WrappedDEK{}, err
	}
	key, id := raw[:dekKeyBytes], b64.EncodeToString(raw[dekKeyBytes:])
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, WrappedDEK{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, WrappedDEK{}, err
	}
	wrapped, err := hpke.Seal(keys.RevealPublic, kdf, aead, dekInfo(keys.Class, keys.Version, id), key)
	clear(key) // the AEAD holds its own expanded key schedule
	if err != nil {
		return nil, WrappedDEK{}, fmt.Errorf("wrap data key: %w", err)
	}
	w := WrappedDEK{ID: id, Class: keys.Class, Version: keys.Version, KEM: keys.RevealPublic.KEM().ID(),
		Wrapped: wrapped, Producer: producer, Created: now.UTC()}
	return &dek{id: id, keys: keys, aead: gcm, created: now}, w, nil
}

func (s *Sealer) registerLoop() {
	defer close(s.done)
	backoff := time.Second
	for {
		select {
		case <-s.stop:
			return
		case <-s.wake:
		case <-time.After(backoff):
		}
		if s.flush(context.Background()) == 0 {
			backoff = time.Second
		} else {
			backoff = min(2*backoff, time.Minute)
		}
	}
}

// flush tries to register every pending DEK and returns how many remain.
func (s *Sealer) flush(ctx context.Context) int {
	s.mu.Lock()
	batch := s.pending
	s.pending = nil
	s.mu.Unlock()
	var failed []WrappedDEK
	for _, w := range batch {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := s.keys.RegisterDEK(rctx, w); err != nil {
			failed = append(failed, w)
		}
		cancel()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = append(failed, s.pending...)
	return len(s.pending)
}
