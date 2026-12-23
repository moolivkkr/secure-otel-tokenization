// gRPC bindings for the SPIFFE Workload API, written in the shape protoc-gen-go-grpc emits (that plugin is
// not available offline). The service name and method paths are the canonical ones
// ("/SpiffeWorkloadAPI/FetchX509SVID", ...), so any SPIFFE Workload API client (go-spiffe, java-spiffe,
// py-spiffe, the spiffe crate, the spiffe npm package) can talk to a server registered with
// RegisterSpiffeWorkloadAPIServer.

package workloadpb

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ServiceName is the canonical (package-less) Workload API service name.
const ServiceName = "SpiffeWorkloadAPI"

const (
	FetchX509SVIDMethod    = "/" + ServiceName + "/FetchX509SVID"
	FetchX509BundlesMethod = "/" + ServiceName + "/FetchX509Bundles"
	FetchJWTSVIDMethod     = "/" + ServiceName + "/FetchJWTSVID"
	FetchJWTBundlesMethod  = "/" + ServiceName + "/FetchJWTBundles"
	ValidateJWTSVIDMethod  = "/" + ServiceName + "/ValidateJWTSVID"
)

// SpiffeWorkloadAPIClient is the client API for the SpiffeWorkloadAPI service.
type SpiffeWorkloadAPIClient interface {
	FetchX509SVID(ctx context.Context, in *X509SVIDRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[X509SVIDResponse], error)
	FetchX509Bundles(ctx context.Context, in *X509BundlesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[X509BundlesResponse], error)
	FetchJWTSVID(ctx context.Context, in *JWTSVIDRequest, opts ...grpc.CallOption) (*JWTSVIDResponse, error)
	FetchJWTBundles(ctx context.Context, in *JWTBundlesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[JWTBundlesResponse], error)
	ValidateJWTSVID(ctx context.Context, in *ValidateJWTSVIDRequest, opts ...grpc.CallOption) (*ValidateJWTSVIDResponse, error)
}

type spiffeWorkloadAPIClient struct{ cc grpc.ClientConnInterface }

// NewSpiffeWorkloadAPIClient returns a client on cc.
func NewSpiffeWorkloadAPIClient(cc grpc.ClientConnInterface) SpiffeWorkloadAPIClient {
	return &spiffeWorkloadAPIClient{cc}
}

func serverStream[Req, Resp any](ctx context.Context, cc grpc.ClientConnInterface, desc *grpc.StreamDesc, method string, in *Req, opts ...grpc.CallOption) (grpc.ServerStreamingClient[Resp], error) {
	stream, err := cc.NewStream(ctx, desc, method, opts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[Req, Resp]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

func (c *spiffeWorkloadAPIClient) FetchX509SVID(ctx context.Context, in *X509SVIDRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[X509SVIDResponse], error) {
	return serverStream[X509SVIDRequest, X509SVIDResponse](ctx, c.cc, &ServiceDesc.Streams[0], FetchX509SVIDMethod, in, opts...)
}

func (c *spiffeWorkloadAPIClient) FetchX509Bundles(ctx context.Context, in *X509BundlesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[X509BundlesResponse], error) {
	return serverStream[X509BundlesRequest, X509BundlesResponse](ctx, c.cc, &ServiceDesc.Streams[1], FetchX509BundlesMethod, in, opts...)
}

func (c *spiffeWorkloadAPIClient) FetchJWTBundles(ctx context.Context, in *JWTBundlesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[JWTBundlesResponse], error) {
	return serverStream[JWTBundlesRequest, JWTBundlesResponse](ctx, c.cc, &ServiceDesc.Streams[2], FetchJWTBundlesMethod, in, opts...)
}

func (c *spiffeWorkloadAPIClient) FetchJWTSVID(ctx context.Context, in *JWTSVIDRequest, opts ...grpc.CallOption) (*JWTSVIDResponse, error) {
	out := new(JWTSVIDResponse)
	if err := c.cc.Invoke(ctx, FetchJWTSVIDMethod, in, out, opts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *spiffeWorkloadAPIClient) ValidateJWTSVID(ctx context.Context, in *ValidateJWTSVIDRequest, opts ...grpc.CallOption) (*ValidateJWTSVIDResponse, error) {
	out := new(ValidateJWTSVIDResponse)
	if err := c.cc.Invoke(ctx, ValidateJWTSVIDMethod, in, out, opts...); err != nil {
		return nil, err
	}
	return out, nil
}

// SpiffeWorkloadAPIServer is the server API for the SpiffeWorkloadAPI service. Embed
// UnimplementedSpiffeWorkloadAPIServer for forward compatibility.
type SpiffeWorkloadAPIServer interface {
	FetchX509SVID(*X509SVIDRequest, grpc.ServerStreamingServer[X509SVIDResponse]) error
	FetchX509Bundles(*X509BundlesRequest, grpc.ServerStreamingServer[X509BundlesResponse]) error
	FetchJWTSVID(context.Context, *JWTSVIDRequest) (*JWTSVIDResponse, error)
	FetchJWTBundles(*JWTBundlesRequest, grpc.ServerStreamingServer[JWTBundlesResponse]) error
	ValidateJWTSVID(context.Context, *ValidateJWTSVIDRequest) (*ValidateJWTSVIDResponse, error)
}

// UnimplementedSpiffeWorkloadAPIServer answers every method with codes.Unimplemented.
type UnimplementedSpiffeWorkloadAPIServer struct{}

func (UnimplementedSpiffeWorkloadAPIServer) FetchX509SVID(*X509SVIDRequest, grpc.ServerStreamingServer[X509SVIDResponse]) error {
	return status.Error(codes.Unimplemented, "method FetchX509SVID not implemented")
}
func (UnimplementedSpiffeWorkloadAPIServer) FetchX509Bundles(*X509BundlesRequest, grpc.ServerStreamingServer[X509BundlesResponse]) error {
	return status.Error(codes.Unimplemented, "method FetchX509Bundles not implemented")
}
func (UnimplementedSpiffeWorkloadAPIServer) FetchJWTSVID(context.Context, *JWTSVIDRequest) (*JWTSVIDResponse, error) {
	return nil, status.Error(codes.Unimplemented, "method FetchJWTSVID not implemented")
}
func (UnimplementedSpiffeWorkloadAPIServer) FetchJWTBundles(*JWTBundlesRequest, grpc.ServerStreamingServer[JWTBundlesResponse]) error {
	return status.Error(codes.Unimplemented, "method FetchJWTBundles not implemented")
}
func (UnimplementedSpiffeWorkloadAPIServer) ValidateJWTSVID(context.Context, *ValidateJWTSVIDRequest) (*ValidateJWTSVIDResponse, error) {
	return nil, status.Error(codes.Unimplemented, "method ValidateJWTSVID not implemented")
}

// RegisterSpiffeWorkloadAPIServer registers srv on s.
func RegisterSpiffeWorkloadAPIServer(s grpc.ServiceRegistrar, srv SpiffeWorkloadAPIServer) {
	s.RegisterService(&ServiceDesc, srv)
}

func streamHandler[Req, Resp any](call func(SpiffeWorkloadAPIServer, *Req, grpc.ServerStreamingServer[Resp]) error) grpc.StreamHandler {
	return func(srv any, stream grpc.ServerStream) error {
		m := new(Req)
		if err := stream.RecvMsg(m); err != nil {
			return err
		}
		return call(srv.(SpiffeWorkloadAPIServer), m, &grpc.GenericServerStream[Req, Resp]{ServerStream: stream})
	}
}

func unaryHandler[Req, Resp any](method string, call func(SpiffeWorkloadAPIServer, context.Context, *Req) (*Resp, error)) grpc.MethodHandler {
	return func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		in := new(Req)
		if err := dec(in); err != nil {
			return nil, err
		}
		if interceptor == nil {
			return call(srv.(SpiffeWorkloadAPIServer), ctx, in)
		}
		info := &grpc.UnaryServerInfo{Server: srv, FullMethod: method}
		return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
			return call(srv.(SpiffeWorkloadAPIServer), ctx, req.(*Req))
		})
	}
}

// ServiceDesc is the grpc.ServiceDesc for SpiffeWorkloadAPI.
var ServiceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*SpiffeWorkloadAPIServer)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "FetchJWTSVID", Handler: unaryHandler(FetchJWTSVIDMethod, SpiffeWorkloadAPIServer.FetchJWTSVID)},
		{MethodName: "ValidateJWTSVID", Handler: unaryHandler(ValidateJWTSVIDMethod, SpiffeWorkloadAPIServer.ValidateJWTSVID)},
	},
	Streams: []grpc.StreamDesc{
		{StreamName: "FetchX509SVID", Handler: streamHandler(SpiffeWorkloadAPIServer.FetchX509SVID), ServerStreams: true},
		{StreamName: "FetchX509Bundles", Handler: streamHandler(SpiffeWorkloadAPIServer.FetchX509Bundles), ServerStreams: true},
		{StreamName: "FetchJWTBundles", Handler: streamHandler(SpiffeWorkloadAPIServer.FetchJWTBundles), ServerStreams: true},
	},
	Metadata: "workload.proto",
}
