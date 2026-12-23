package workloadapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/workloadapi/workloadpb"
)

// SecurityHeader is the metadata key every Workload API request must carry with the value "true".
const SecurityHeader = "workload.spiffe.io"

// Config configures a Server.
type Config struct {
	Source *Source
	// Allow lists the uids/gids that may call the API. It must not be empty: there is no "allow all".
	Allow Allowlist
	// JWTMinter serves FetchJWTSVID; nil answers codes.Unimplemented.
	JWTMinter JWTMinter
	Logger    *slog.Logger
	Now       func() time.Time
}

// Server implements the SPIFFE Workload API over a Unix domain socket.
type Server struct {
	workloadpb.UnimplementedSpiffeWorkloadAPIServer
	cfg Config
	log *slog.Logger
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Source == nil {
		return nil, errors.New("workloadapi: no Source")
	}
	if cfg.Allow.Empty() {
		return nil, errors.New("workloadapi: the uid/gid allowlist is empty")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{cfg: cfg, log: log}, nil
}

// GRPCServer returns a grpc.Server with the Workload API registered, peer-credential transport and the
// security-header / allowlist interceptors.
func (s *Server) GRPCServer() *grpc.Server {
	g := grpc.NewServer(grpc.Creds(peerCreds{}),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			if err := s.authorize(ctx, info.FullMethod); err != nil {
				return nil, err
			}
			return h(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if err := s.authorize(ss.Context(), info.FullMethod); err != nil {
				return err
			}
			return h(srv, ss)
		}))
	workloadpb.RegisterSpiffeWorkloadAPIServer(g, s)
	return g
}

// Listen creates the Unix socket at path, replacing a stale socket (never another file type). The socket
// is world-connectable (0666): access is decided per call from the caller's peer credentials, as SPIRE's
// agent does. Closing the listener removes the socket.
func Listen(path string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("workloadapi: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ListenAndServe is Listen + Serve: it serves until ctx is done, then removes the socket.
func (s *Server) ListenAndServe(ctx context.Context, path string) error {
	ln, err := Listen(path)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is done.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	g := s.GRPCServer()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			g.Stop() // streams never end on their own; GracefulStop would wait forever
		case <-done:
		}
	}()
	err := g.Serve(ln)
	close(done)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (s *Server) authorize(ctx context.Context, method string) error {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(SecurityHeader); len(v) != 1 || v[0] != "true" {
		return status.Error(codes.InvalidArgument, "security header missing from request")
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.PermissionDenied, "no peer credentials")
	}
	ai, ok := p.AuthInfo.(AuthInfo)
	if !ok {
		return status.Error(codes.PermissionDenied, "no peer credentials")
	}
	if !s.cfg.Allow.Allows(ai.Cred) {
		s.log.Warn("workloadapi: caller denied", "method", method, "peer", ai.Cred.String())
		return status.Error(codes.PermissionDenied, "caller is not allowed to use the Workload API")
	}
	return nil
}

func concatDER(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, c.Raw...)
	}
	return out
}

// bundleKey is the trust domain's SPIFFE ID, the key the Workload API uses for bundle maps.
func bundleKey(td string) string { return "spiffe://" + td }

// await blocks until ready(st) holds, returning the state, or until ctx ends.
func (s *Server) await(ctx context.Context, ready func(State) bool) (State, <-chan struct{}, error) {
	for {
		st, ch := s.cfg.Source.Snapshot()
		if ready(st) {
			return st, ch, nil
		}
		select {
		case <-ctx.Done():
			return State{}, nil, ctx.Err()
		case <-ch:
		}
	}
}

// stream sends build(st) now and whenever version(st) changes, until the client goes away.
func stream[T any](s *Server, ctx context.Context, ready func(State) bool, version func(State) [2]uint64,
	build func(State) *T, send func(*T) error) error {
	last := [2]uint64{^uint64(0), ^uint64(0)}
	for {
		st, ch, err := s.await(ctx, ready)
		if err != nil {
			return nil // client cancelled or server stopping
		}
		if v := version(st); v != last {
			if err := send(build(st)); err != nil {
				return err
			}
			last = v
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ch:
		}
	}
}

func hasSVID(st State) bool   { return len(st.Chain) > 0 }
func hasBundle(st State) bool { return len(st.Bundle) > 0 }

// FetchX509SVID implements the Workload API. The stream waits for an SVID and a bundle, sends them and every
// change, and ends with PermissionDenied once the SVID it served is withdrawn (Source.ClearX509SVID): no
// identity is available to this caller any more.
func (s *Server) FetchX509SVID(_ *workloadpb.X509SVIDRequest, ss grpc.ServerStreamingServer[workloadpb.X509SVIDResponse]) error {
	ctx := ss.Context()
	last := [2]uint64{^uint64(0), ^uint64(0)}
	sent := false
	for {
		st, ch := s.cfg.Source.Snapshot()
		switch {
		case hasSVID(st) && hasBundle(st):
			if v := [2]uint64{st.svidVer, st.bundleVer}; v != last {
				if err := ss.Send(&workloadpb.X509SVIDResponse{Svids: []*workloadpb.X509SVID{{
					SpiffeId:    st.SPIFFEID,
					X509Svid:    concatDER(st.Chain),
					X509SvidKey: st.KeyPKCS8,
					Bundle:      concatDER(st.Bundle),
				}}}); err != nil {
					return err
				}
				last, sent = v, true
			}
		case sent && !hasSVID(st):
			return status.Error(codes.PermissionDenied, "no identity issued")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ch:
		}
	}
}

// FetchX509Bundles implements the Workload API.
func (s *Server) FetchX509Bundles(_ *workloadpb.X509BundlesRequest, ss grpc.ServerStreamingServer[workloadpb.X509BundlesResponse]) error {
	return stream(s, ss.Context(), func(st State) bool { return st.TrustDomain != "" && hasBundle(st) },
		func(st State) [2]uint64 { return [2]uint64{st.bundleVer, 0} },
		func(st State) *workloadpb.X509BundlesResponse {
			return &workloadpb.X509BundlesResponse{Bundles: map[string][]byte{bundleKey(st.TrustDomain): concatDER(st.Bundle)}}
		}, ss.Send)
}

// FetchJWTBundles implements the Workload API. Without JWT authorities (no tenant bundle configured) it
// answers codes.Unavailable instead of blocking forever.
func (s *Server) FetchJWTBundles(_ *workloadpb.JWTBundlesRequest, ss grpc.ServerStreamingServer[workloadpb.JWTBundlesResponse]) error {
	if st, _ := s.cfg.Source.Snapshot(); st.JWTKeys == nil {
		return status.Error(codes.Unavailable, "no JWT authorities available")
	}
	var encErr error
	err := stream(s, ss.Context(), func(st State) bool { return st.TrustDomain != "" && st.JWTKeys != nil },
		func(st State) [2]uint64 { return [2]uint64{st.jwtVer, 0} },
		func(st State) *workloadpb.JWTBundlesResponse {
			b, err := json.Marshal(st.JWTKeys)
			if err != nil {
				encErr = err
			}
			return &workloadpb.JWTBundlesResponse{Bundles: map[string][]byte{bundleKey(st.TrustDomain): b}}
		}, func(r *workloadpb.JWTBundlesResponse) error {
			if encErr != nil {
				return status.Error(codes.Internal, "encode JWT bundle")
			}
			return ss.Send(r)
		})
	return err
}

// FetchJWTSVID implements the Workload API by delegating to the configured JWTMinter.
func (s *Server) FetchJWTSVID(ctx context.Context, req *workloadpb.JWTSVIDRequest) (*workloadpb.JWTSVIDResponse, error) {
	if len(req.GetAudience()) == 0 || slices.Contains(req.GetAudience(), "") {
		return nil, status.Error(codes.InvalidArgument, "audience must be specified")
	}
	if s.cfg.JWTMinter == nil {
		return nil, status.Error(codes.Unimplemented, "JWT-SVIDs are not configured on this agent")
	}
	st, _ := s.cfg.Source.Snapshot()
	if st.SPIFFEID == "" {
		return nil, status.Error(codes.Unavailable, "no identity issued yet")
	}
	if id := req.GetSpiffeId(); id != "" && id != st.SPIFFEID {
		return nil, status.Errorf(codes.PermissionDenied, "no identity issued for %q", id)
	}
	tok, err := s.cfg.JWTMinter.MintJWTSVID(ctx, st.SPIFFEID, req.GetAudience())
	if err != nil {
		s.log.Warn("workloadapi: JWT-SVID mint failed", "error", err)
		return nil, status.Error(codes.Unavailable, "could not obtain a JWT-SVID")
	}
	// Never hand out a token for another identity, whatever the minter returned.
	if sub, err := unverifiedSubject(tok); err != nil || sub != st.SPIFFEID {
		s.log.Error("workloadapi: minted JWT-SVID has an unexpected subject", "sub", sub, "want", st.SPIFFEID, "error", err)
		return nil, status.Error(codes.Internal, "minted JWT-SVID does not match the agent identity")
	}
	return &workloadpb.JWTSVIDResponse{Svids: []*workloadpb.JWTSVID{{SpiffeId: st.SPIFFEID, Svid: tok}}}, nil
}

func unverifiedSubject(tok string) (string, error) {
	jws, err := jose.ParseSigned(tok, jwtSVIDAlgs)
	if err != nil {
		return "", err
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &c); err != nil {
		return "", err
	}
	if _, err := principal.ParseSPIFFEID(c.Sub); err != nil {
		return "", err
	}
	return c.Sub, nil
}

// ValidateJWTSVID implements the Workload API against the JWT authorities in the Source.
func (s *Server) ValidateJWTSVID(_ context.Context, req *workloadpb.ValidateJWTSVIDRequest) (*workloadpb.ValidateJWTSVIDResponse, error) {
	if req.GetAudience() == "" {
		return nil, status.Error(codes.InvalidArgument, "audience must be specified")
	}
	if req.GetSvid() == "" {
		return nil, status.Error(codes.InvalidArgument, "svid must be specified")
	}
	st, _ := s.cfg.Source.Snapshot()
	bundles := map[string]*jose.JSONWebKeySet{}
	if st.JWTKeys != nil {
		bundles[st.TrustDomain] = st.JWTKeys
	}
	id, claims, err := ValidateJWTSVID(req.GetSvid(), req.GetAudience(), bundles, s.cfg.Now())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	pb, err := structpb.NewStruct(claims)
	if err != nil {
		return nil, status.Error(codes.Internal, "claims are not representable")
	}
	return &workloadpb.ValidateJWTSVIDResponse{SpiffeId: id, Claims: pb}, nil
}
