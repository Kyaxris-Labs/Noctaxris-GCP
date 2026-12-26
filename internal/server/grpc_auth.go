package server

import (
	"context"
	"errors"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// authenticateGRPC validates Bearer credentials from gRPC metadata and attaches a principal.
func (s *Server) authenticateGRPC(ctx context.Context) (context.Context, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx, status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return ctx, status.Error(codes.Unauthenticated, "Request is missing required authentication credential.")
	}
	raw := vals[0]
	const prefix = "Bearer "
	if !strings.HasPrefix(raw, prefix) {
		return ctx, status.Error(codes.Unauthenticated, "Request is missing required authentication credential.")
	}
	token := strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	if token == "" {
		return ctx, status.Error(codes.Unauthenticated, "Request is missing required authentication credential.")
	}
	p, err := s.authn.AuthenticateToken(token)
	if err != nil {
		if errors.Is(err, authn.ErrUnauthenticated) || errors.Is(err, authn.ErrInvalidToken) {
			return ctx, status.Error(codes.Unauthenticated, "Request had invalid authentication credentials.")
		}
		return ctx, status.Errorf(codes.Internal, "authenticate: %v", err)
	}
	return context.WithValue(ctx, ctxPrincipal, p), nil
}

func (s *Server) unaryAuthInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	ctx, err := s.authenticateGRPC(ctx)
	if err != nil {
		return nil, err
	}
	if err := enforceGRPCScopes(ctx, info); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

type authStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s authStream) Context() context.Context { return s.ctx }

func (s *Server) streamAuthInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	ctx, err := s.authenticateGRPC(ss.Context())
	if err != nil {
		return err
	}
	if err := enforceGRPCStreamScopes(ctx, info); err != nil {
		return err
	}
	return handler(srv, authStream{ServerStream: ss, ctx: ctx})
}

func enforceGRPCScopes(ctx context.Context, info *grpc.UnaryServerInfo) error {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "Request is missing required authentication credential.")
	}
	fullMethod := ""
	if info != nil {
		fullMethod = info.FullMethod
	}
	return enforceGRPCScopePrincipal(p, fullMethod)
}

func enforceGRPCStreamScopes(ctx context.Context, info *grpc.StreamServerInfo) error {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "Request is missing required authentication credential.")
	}
	fullMethod := ""
	if info != nil {
		fullMethod = info.FullMethod
	}
	return enforceGRPCScopePrincipal(p, fullMethod)
}

func enforceGRPCScopePrincipal(p authn.Principal, fullMethod string) error {
	if p.IsRoot || !p.HasExplicitScopes() {
		return nil
	}
	req := grpcScopeRequirement(fullMethod)
	if !req.mapped {
		if authn.ScopeGrantsAllAPIs(p.Scopes) {
			return nil
		}
		return status.Error(codes.PermissionDenied, authn.InsufficientScopeMessage)
	}
	if !authn.ScopeAllowsAny(p.Scopes, req.services, req.access) {
		return status.Error(codes.PermissionDenied, authn.InsufficientScopeMessage)
	}
	return nil
}

// newGRPCServer builds a gRPC server with Bearer auth interceptors.
func (s *Server) newGRPCServer() *grpc.Server {
	return grpc.NewServer(
		grpc.UnaryInterceptor(s.unaryAuthInterceptor),
		grpc.StreamInterceptor(s.streamAuthInterceptor),
	)
}
