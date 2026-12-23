package main

import (
	"context"
	"errors"
	"runtime"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// kmsUnavailable marks an unwrap that failed because KMS did not do its part (outage, throttling,
// access denied, disabled key), as opposed to a bad token or data key.
type kmsUnavailable struct{ err error }

func (e *kmsUnavailable) Error() string { return "kms unavailable: " + e.err.Error() }
func (e *kmsUnavailable) Unwrap() error { return e.err }

func isKMSUnavailable(err error) bool {
	var k *kmsUnavailable
	return errors.As(err, &k)
}

// kmsAPI marks failures of the two calls made while unwrapping. Everything is an outage except
// InvalidCiphertextException, which AWS returns for a bad ciphertext.
type kmsAPI struct{ kmskeys.API }

func markKMS(err error) error {
	var bad *types.InvalidCiphertextException
	if err == nil || errors.As(err, &bad) {
		return err
	}
	return &kmsUnavailable{err}
}

func (a kmsAPI) Decapsulate(ctx context.Context, in *kms.DecapsulateInput, o ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	out, err := a.API.Decapsulate(ctx, in, o...)
	return out, markKMS(err)
}

func (a kmsAPI) DeriveSharedSecret(ctx context.Context, in *kms.DeriveSharedSecretInput, o ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	out, err := a.API.DeriveSharedSecret(ctx, in, o...)
	return out, markKMS(err)
}

// unwrapFlights makes concurrent first uses of one data key unwrap it once. The Opener caches
// unwrapped keys but does not merge concurrent misses.
type unwrapFlights struct {
	mu     sync.Mutex
	warm   map[string]bool // data keys the Opener has cached; only registered ids get here
	flying map[string]*unwrapFlight
}

type unwrapFlight struct {
	done chan struct{}
	err  error // set only if KMS was unavailable: then the waiters fail too instead of queueing up
}

// open reveals one token. Errors: tokencrypto.ErrUnknownDEK, tokencrypto.ErrTampered, a
// kmsUnavailable or context error (not the token's fault), or any other: the data key does not
// unwrap.
func (t *Tenant) open(ctx context.Context, tok, dekID string) (string, error) {
	f := &t.flights
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		f.mu.Lock()
		if f.warm[dekID] {
			f.mu.Unlock()
			v, _, err := t.Opener.Reveal(tok, t.Registry.Get)
			return v, err
		}
		if fl := f.flying[dekID]; fl != nil {
			f.mu.Unlock()
			select {
			case <-fl.done:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			if fl.err != nil {
				return "", fl.err
			}
			continue
		}
		if f.flying == nil {
			f.warm, f.flying = map[string]bool{}, map[string]*unwrapFlight{}
		}
		fl := &unwrapFlight{done: make(chan struct{})}
		f.flying[dekID] = fl
		f.mu.Unlock()

		var v string
		var err error
		func() {
			defer func() { // also on panic, so waiters never hang
				f.mu.Lock()
				delete(f.flying, dekID)
				if isKMSUnavailable(err) {
					fl.err = err
				}
				f.mu.Unlock()
				close(fl.done)
			}()
			if v, _, err = t.Opener.Reveal(tok, t.Registry.Get); err == nil {
				f.mu.Lock()
				f.warm[dekID] = true
				f.mu.Unlock()
			}
		}()
		return v, err
	}
}

// unwrapWorkers bounds how many data keys one request unwraps (KMS round trips) at a time.
const unwrapWorkers = 16

// openItem is one token of a batch: the caller sets tok and parsed, openAll sets value or err.
type openItem struct {
	tok    string
	parsed *tokencrypto.Parsed
	hash   string // for the audit record
	value  string
	err    error
}

// openAll reveals items in place, data keys in parallel. It returns an error, and the items must
// not be used, if KMS was unavailable or ctx ended.
func (t *Tenant) openAll(ctx context.Context, items []*openItem) error {
	byDEK := map[string][]*openItem{}
	for _, it := range items {
		byDEK[it.parsed.DEKID] = append(byDEK[it.parsed.DEKID], it)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	groups := make(chan []*openItem)
	var wg sync.WaitGroup
	for range min(unwrapWorkers, len(byDEK)) {
		wg.Go(func() {
			for g := range groups {
				if err := t.openGroup(ctx, g); err != nil {
					cancel(err)
				}
			}
		})
	}
	for _, g := range byDEK {
		groups <- g // after a failure openGroup returns at once
	}
	close(groups)
	wg.Wait()
	return context.Cause(ctx)
}

// openGroup reveals tokens sharing one data key: one after the other until the first success, which
// means the key is unwrapped and cached, then the rest on several CPUs.
func (t *Tenant) openGroup(ctx context.Context, g []*openItem) error {
	var badDEK error // the data key does not unwrap: do not ask KMS again for every token
	for i, it := range g {
		if badDEK != nil {
			it.err = badDEK
			continue
		}
		it.value, it.err = t.open(ctx, it.tok, it.parsed.DEKID)
		switch {
		case it.err == nil:
			rest := g[i+1:]
			parallel(len(rest), parallelMin, func(lo, hi int) {
				for _, it := range rest[lo:hi] {
					if ctx.Err() != nil {
						return
					}
					it.value, _, it.err = t.Opener.Reveal(it.tok, t.Registry.Get)
				}
			})
			return ctx.Err()
		case errors.Is(it.err, tokencrypto.ErrTampered), errors.Is(it.err, tokencrypto.ErrUnknownDEK):
		case isKMSUnavailable(it.err), ctx.Err() != nil:
			return it.err
		default:
			badDEK = it.err
		}
	}
	return nil
}

// parallelMin is how many tokens are worth a goroutine: about 0.1 ms of work.
const parallelMin = 128

// parallelMax is the most CPUs one request uses at a time: more gained nothing in
// BenchmarkBatch5000, and leaves them to other requests.
const parallelMax = 4

// parallel calls f for consecutive ranges of at least least items that together cover [0, n), on up
// to parallelMax CPUs, and returns when all calls have.
func parallel(n, least int, f func(lo, hi int)) {
	parts := min(runtime.GOMAXPROCS(0), parallelMax, n/least)
	if parts <= 1 {
		f(0, n)
		return
	}
	var wg sync.WaitGroup
	for i := range parts {
		wg.Go(func() { f(i*n/parts, (i+1)*n/parts) })
	}
	wg.Wait()
}
