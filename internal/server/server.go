package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/audit"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/httpegress"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/tlsutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/artifactregistry"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/version"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
)

const (
	requestIDHeader = "X-Request-Id"
	shutdownTimeout = 10 * time.Second
	catcherMaxBody  = 1 << 20 // 1 MiB
)

type ctxKey int

const (
	ctxPrincipal ctxKey = iota + 1
	ctxRequestID
)

// Server is the combined REST + gRPC (h2c) listener.
type Server struct {
	cfg           config.Config
	store         *store.Store
	audit         *audit.Writer
	authn         *authn.Authenticator
	authz         *authz.Evaluator
	grpc          *grpc.Server
	mux           *http.ServeMux
	now           func() time.Time
	clockMu       sync.RWMutex
	clockOverride *time.Time
}

// New builds a Server with health routes, identity REST, and gRPC Bearer auth.
func New(cfg config.Config, st *store.Store, aud *audit.Writer) *Server {
	s := &Server{
		cfg:   cfg,
		store: st,
		audit: aud,
		authn: &authn.Authenticator{
			RootServiceAccount: cfg.RootServiceAccount,
			RootAccessToken:    cfg.RootAccessToken,
			Tokens:             st,
			ToolkitUsers:       st,
		},
		authz: &authz.Evaluator{Policies: st, Roles: st, Parents: st},
		mux:   http.NewServeMux(),
		now:   func() time.Time { return time.Now().UTC() },
	}
	s.authz.Now = s.effectiveNow
	s.registerREST()
	s.registerOIDCLab()
	s.registerIdentity()
	s.registerData()
	s.registerDocsCrypto()
	s.registerServerless()
	s.registerAnalytics()
	s.registerAppsBuild()
	s.registerLocationTriggers()
	s.registerComputeData()
	s.registerManagedKafka()
	s.registerSecurity()
	s.registerStorageAI()
	s.registerGKEEdge()
	s.registerCloudAudit()
	s.registerSecurityCenter()
	s.registerOrgPolicy()
	s.registerAccessContextManager()
	s.registerCloudAsset()
	return s
}

// GRPC returns the underlying gRPC server for service registration.
func (s *Server) GRPC() *grpc.Server { return s.grpc }

// Authz returns the IAM evaluator for handlers.
func (s *Server) Authz() *authz.Evaluator { return s.authz }

// PrincipalFromContext returns the authenticated principal when present.
func PrincipalFromContext(ctx context.Context) (authn.Principal, bool) {
	p, ok := ctx.Value(ctxPrincipal).(authn.Principal)
	return p, ok
}

// RequestIDFromContext returns the request id when present.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(ctxRequestID).(string)
	return id
}

func (s *Server) registerREST() {
	healthPath, readyPath, versionPath := s.cfg.HealthPaths()
	s.mux.HandleFunc(healthPath, s.handleHealth)
	s.mux.HandleFunc(readyPath, s.handleReady)
	s.mux.HandleFunc(versionPath, s.handleVersion)
	catchers := []string{httpegress.LabHTTPCatcherAliasPath, httpegress.LabDeliveriesPath}
	if !s.cfg.StripProduct {
		catchers = append([]string{httpegress.LabHTTPCatcherPath}, catchers...)
	}
	for _, catcher := range catchers {
		s.mux.HandleFunc("GET "+catcher, s.handleHTTPCatcherDump)
		s.mux.HandleFunc("POST "+catcher, s.handleHTTPCatcherAccept)
		s.mux.HandleFunc("POST "+catcher+"/{rest...}", s.handleHTTPCatcherAccept)
	}
	s.registerLabForensics()
	s.registerStandaloneProject()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		gcperrors.WriteREST(w, http.StatusMethodNotAllowed, gcperrors.StatusInvalidArgument, "method not allowed")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		gcperrors.WriteREST(w, http.StatusMethodNotAllowed, gcperrors.StatusInvalidArgument, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"version": version.Version})
}

func (s *Server) handleHTTPCatcherDump(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"deliveries": store.ListHTTPCatcherDeliveries()})
}

func (s *Server) handleHTTPCatcherAccept(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	body, err := io.ReadAll(io.LimitReader(r.Body, catcherMaxBody+1))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusInvalidArgument, "read body")
		return
	}
	if len(body) > catcherMaxBody {
		gcperrors.WriteREST(w, http.StatusRequestEntityTooLarge, gcperrors.StatusInvalidArgument, "body too large")
		return
	}
	store.RecordHTTPCatcherDelivery(string(body), strings.TrimSpace(r.Header.Get("Authorization")))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// Handler returns the h2c-capable HTTP handler (REST + gRPC).
func (s *Server) Handler() http.Handler {
	inner := http.HandlerFunc(s.serveHTTP)
	return h2c.NewHandler(errorEnvelopeMiddleware(s.withMiddleware(inner)), &http2.Server{})
}

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(requestIDHeader)
		if reqID == "" {
			reqID = newRequestID()
		}
		w.Header().Set(requestIDHeader, reqID)
		rewriteLabHostPath(r)
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)

		// Browser CORS preflight requests carry no Authorization header. Answer
		// them before the Bearer gate so Google API clients can preflight.
		if r.Method == http.MethodOptions &&
			(r.Header.Get("Origin") != "" || r.Header.Get("Access-Control-Request-Method") != "") {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
			methods := strings.TrimSpace(r.Header.Get("Access-Control-Request-Method"))
			if methods == "" {
				methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
			}
			headers := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers"))
			if headers == "" {
				headers = "Authorization, Content-Type, X-Goog-Api-Client, X-Goog-Request-Params"
			}
			w.Header().Set("Access-Control-Allow-Methods", methods)
			w.Header().Set("Access-Control-Allow-Headers", headers)
			w.Header().Set("Access-Control-Max-Age", "3600")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// GOOG4 HMAC authenticates only the GCS XML plane. Reject it elsewhere before
		// public-path short-circuit so HMAC cannot mint OAuth or reach other APIs.
		if isGOOG4HMACAuth(r.Header.Get("Authorization")) && !strings.HasPrefix(r.URL.Path, "/storage/xml/") {
			gcperrors.Unauthenticated(w, "")
			return
		}

		if authn.IsInactiveStripPath(r.URL.Path, s.cfg.StripProduct) {
			http.NotFound(w, r)
			return
		}

		if authn.IsPublicPath(r.URL.Path, s.cfg.StripProduct) {
			// Optional Bearer: edge handlers (/lb/, /cdn/, /run/) may Evaluate Invoker
			// or storage IAM when a valid token is present; missing Bearer stays anonymous.
			if p, err := s.authn.AuthenticateRequest(r); err == nil {
				ctx = context.WithValue(ctx, ctxPrincipal, p)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// gRPC auth is enforced by interceptors once services register; REST requires Bearer now.
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Lab GCS V4 signed URLs authenticate via query signature (verified in the GCS handler).
		// Only object GET/PUT signed-URL paths may skip Bearer; never open IAM or other /storage/ admin.
		if store.HasV4Signature(r.URL.Query()) && r.Header.Get("Authorization") == "" {
			if store.IsV4SignedURLPath(r.URL.Path) {
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// XML HMAC (GOOG4 header) authenticates in the XML handler; do not require Bearer.
		if isGOOG4HMACAuth(r.Header.Get("Authorization")) && strings.HasPrefix(r.URL.Path, "/storage/xml/") {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Anonymous Cloud Storage JSON reads reach the GCS handler, which applies
		// the bucket's allUsers bindings via EvaluateAllUsersAny and returns 401
		// when no public permission exists.
		if isAnonymousStorageRead(r) {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		p, err := s.authn.AuthenticateRequest(r)
		if err != nil {
			if errors.Is(err, authn.ErrUnauthenticated) || errors.Is(err, authn.ErrInvalidToken) {
				if artifactregistry.IsRegistryV2Path(r.URL.Path) {
					artifactregistry.WriteRegistryUnauthorized(w, r)
					return
				}
				if errors.Is(err, authn.ErrInvalidToken) {
					gcperrors.Unauthenticated(w, "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie or other valid authentication credential. See https://developers.google.com/identity/sign-in/web/devconsole-project.")
				} else {
					gcperrors.Unauthenticated(w, "")
				}
				return
			}
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		ctx = context.WithValue(ctx, ctxPrincipal, p)
		if !s.enforceRequestScopes(w, r, p) {
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		s.grpc.ServeHTTP(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// isAnonymousStorageRead reports bearerless GET/HEAD requests on the Cloud
// Storage JSON planes. The GCS handler evaluates allUsers IAM and fails closed
// with 401 when the bucket grants no public permission.
func isAnonymousStorageRead(r *http.Request) bool {
	if r.Header.Get("Authorization") != "" {
		return false
	}
	if strings.TrimSpace(r.URL.Query().Get("access_token")) != "" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	return strings.HasPrefix(path, "/storage/v1/b/") ||
		strings.HasPrefix(path, "/download/storage/v1/b/")
}

// ListenAndServeContext serves until ctx is cancelled, then drains with a timeout.
func (s *Server) ListenAndServeContext(ctx context.Context) error {
	handler := s.Handler()
	var cloudPaths tlsutil.Paths
	var cloudTLS *tls.Config
	if s.cfg.CloudHosts {
		secretsDir := filepath.Dir(store.DefaultMasterKeyPath(s.cfg.DataRoot))
		if strings.TrimSpace(s.cfg.MasterKeyPath) != "" {
			secretsDir = filepath.Dir(s.cfg.MasterKeyPath)
		}
		var err error
		cloudPaths, err = tlsutil.EnsureServerCert(secretsDir, time.Time{}, s.cfg.StripProduct)
		if err != nil {
			return fmt.Errorf("cloud-hosts cert: %w", err)
		}
		cloudTLS, err = tlsutil.LoadTLSConfig(cloudPaths)
		if err != nil {
			return err
		}
	}

	main := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 2)
	go func() {
		var err error
		if s.cfg.TLSEnabled() {
			err = main.ListenAndServeTLS(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		} else {
			err = main.ListenAndServe()
		}
		errCh <- err
	}()

	var cloud *http.Server
	if s.cfg.CloudHosts {
		cloud = &http.Server{
			Addr:              s.cfg.CloudHostsListen,
			Handler:           handler,
			TLSConfig:         cloudTLS,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			errCh <- cloud.ListenAndServeTLS(cloudPaths.ServerCert, cloudPaths.ServerKey)
		}()
	}

	select {
	case <-ctx.Done():
		if s.grpc != nil {
			s.grpc.GracefulStop()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = main.Shutdown(shutdownCtx)
		if cloud != nil {
			_ = cloud.Shutdown(shutdownCtx)
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
