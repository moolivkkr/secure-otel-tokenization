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
//
// Prepared classes (Prepare) never touch the network on the record path: each DEK is registered
// before its first use, and the background loop prepares and registers the next DEK ahead of
// rotation. If that fails, the current (registered) DEK stays in use up to MaxAge, then values of
// that class fail to tokenize (and are masked by the engine). Classes that were not prepared fall
// back to creating a DEK on first use and registering it asynchronously.
type Sealer struct {
	keys     KeyProvider
	producer string        // machine identity recorded with each DEK (Athenz principal later)
	rotate   time.Duration // DEK lifetime
	now      func() time.Time

	// MaxAge bounds how long a prepared class keeps using its DEK when the next one cannot be
	// registered. Defaults to 6 x the rotation interval.
	MaxAge time.Duration
	// Warn, if set, receives background rotation failures.
	Warn func(msg, class string, err error)

	mu       sync.Mutex
	current  map[string]*dek // per class
	next     map[string]*dek // registered successors, swapped in at rotation
	prepared map[string]bool // classes whose DEKs are registered before use
	pending  []WrappedDEK    // lazy path: registered asynchronously; only the reveal key opens it
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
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
		keys: keys, producer: producer, rotate: rotate, now: time.Now, MaxAge: 6 * rotate,
		current: map[string]*dek{}, next: map[string]*dek{}, prepared: map[string]bool{},
		wake: make(chan struct{}, 1),
	}
}

// registerTimeout bounds each DEK registration call.
const registerTimeout = 5 * time.Second

// Prepare creates and registers one DEK per class before any value is tokenized, so every token
// is revealable from the moment it exists. It fails if any class has no keys or the registry
// refuses the DEK.
func (s *Sealer) Prepare(ctx context.Context, classes []string) error {
	for _, c := range classes {
		d, err := s.newRegistered(ctx, c)
		if err != nil {
			return fmt.Errorf("class %s: %w", c, err)
		}
		s.mu.Lock()
		s.current[c], s.prepared[c] = d, true
		s.mu.Unlock()
	}
	return nil
}

// newRegistered fetches the class keys, creates a DEK and registers it. No lock is held.
func (s *Sealer) newRegistered(ctx context.Context, class string) (*dek, error) {
	keys, err := s.keys.ClassKeys(ctx, class)
	if err != nil {
		return nil, fmt.Errorf("class keys: %w", err)
	}
	d, w, err := newDEK(keys, s.producer, s.now())
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, registerTimeout)
	defer cancel()
	if err := s.keys.RegisterDEK(rctx, w); err != nil {
		return nil, fmt.Errorf("register data key: %w", err)
	}
	return d, nil
}

// rotationLead is how long before expiry the next DEK is prepared.
func (s *Sealer) rotationLead() time.Duration { return min(s.rotate/10, 5*time.Minute) }

// prepareNext registers a successor for every prepared class that is due within the lead time
// and has none yet. It returns how many classes still need one.
func (s *Sealer) prepareNext(ctx context.Context) int {
	now := s.now()
	var due []string
	s.mu.Lock()
	for c := range s.prepared {
		if s.next[c] == nil && now.Sub(s.current[c].created) >= s.rotate-s.rotationLead() {
			due = append(due, c)
		}
	}
	s.mu.Unlock()
	missing := 0
	for _, c := range due {
		d, err := s.newRegistered(ctx, c)
		if err != nil {
			missing++
			if s.Warn != nil {
				s.Warn("next data key not registered; current key stays in use", c, err)
			}
			continue
		}
		s.mu.Lock()
		s.next[c] = d
		s.mu.Unlock()
	}
	return missing
}

// Start runs the background loop: it registers lazily created DEKs and prepares successors for
// prepared classes ahead of rotation, retrying failures with backoff up to one minute.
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
	now := s.now()
	if d := s.current[class]; d != nil && now.Sub(d.created) < s.rotate {
		return d, nil
	}
	if s.prepared[class] {
		if n := s.next[class]; n != nil {
			s.current[class], s.next[class] = n, nil
			n.created = now // its lifetime starts at first use
			return n, nil
		}
		if d := s.current[class]; now.Sub(d.created) < s.MaxAge {
			return d, nil // overdue: the loop keeps retrying with backoff
		}
		return nil, fmt.Errorf("class %s: data key older than %v and no registered successor", class, s.MaxAge)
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
	s.signal()
	return d, nil
}

func (s *Sealer) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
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
	wrapped, err := hpke.Seal(keys.RevealPublic, kdfFor(keys.RevealPublic.KEM().ID()), aead, dekInfo(keys.Class, keys.Version, id), key)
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
		case <-time.After(min(backoff, s.rotationLead())):
		}
		if s.flush(context.Background())+s.prepareNext(context.Background()) == 0 {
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
		rctx, cancel := context.WithTimeout(ctx, registerTimeout)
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
