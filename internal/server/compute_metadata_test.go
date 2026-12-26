package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestComputeMetadataProjectAndScopes(t *testing.T) {
	srv, cfg := labForensicsServer(t, false, false)
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/computeMetadata/v1/project/project-id", cfg.ProjectID},
		{"/computeMetadata/v1/project/numeric-project-id", store.LabProjectNumber(cfg.ProjectID)},
		{"/computeMetadata/v1/instance/service-accounts/default/scopes", "https://www.googleapis.com/auth/cloud-platform"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Metadata-Flavor", "Google")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", tc.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s body=%q want %q", tc.path, rec.Body.String(), tc.want)
		}
		if rec.Header().Get("Metadata-Flavor") != "Google" {
			t.Fatalf("%s missing Metadata-Flavor response header", tc.path)
		}
	}
}

func TestComputeMetadataIdentityStandardAndFull(t *testing.T) {
	srv, cfg := labForensicsServer(t, false, false)
	issuer := "https://accounts.google.com"
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	identityURL := "/computeMetadata/v1/instance/service-accounts/default/identity"
	req := httptest.NewRequest(http.MethodGet,
		identityURL+"?audience="+url.QueryEscape("https://service.example")+"&format=standard", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.RemoteAddr = "169.254.1.2:4567"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity standard status=%d body=%s", rec.Code, rec.Body.String())
	}
	token := strings.TrimSpace(rec.Body.String())
	claims, err := jwtutil.VerifyCompactRS256(token, jwks)
	if err != nil {
		t.Fatalf("verify identity token: %v", err)
	}
	if claims["iss"] != issuer || claims["aud"] != "https://service.example" {
		t.Fatalf("identity claims = %#v", claims)
	}
	email := "runtime@" + cfg.ProjectID + ".iam.gserviceaccount.com"
	if claims["email"] != email || claims["email_verified"] != true {
		t.Fatalf("identity email claims = %#v", claims)
	}
	if claims["sub"] == "" || claims["sub"] != claims["azp"] {
		t.Fatalf("identity subject claims = %#v", claims)
	}
	if _, ok := claims["google"]; ok {
		t.Fatalf("standard format must omit google.compute_engine: %#v", claims)
	}

	req = httptest.NewRequest(http.MethodGet,
		identityURL+"?audience="+url.QueryEscape("https://service.example")+"&format=full&licenses=TRUE", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.RemoteAddr = "169.254.1.2:4567"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity full status=%d body=%s", rec.Code, rec.Body.String())
	}
	claims, err = jwtutil.VerifyCompactRS256(strings.TrimSpace(rec.Body.String()), jwks)
	if err != nil {
		t.Fatal(err)
	}
	google, _ := claims["google"].(map[string]any)
	compute, _ := google["compute_engine"].(map[string]any)
	if compute["project_id"] != cfg.ProjectID || compute["zone"] != "us-central1-a" {
		t.Fatalf("compute_engine claims = %#v", compute)
	}
	if _, ok := compute["license_id"]; !ok {
		t.Fatalf("licenses=TRUE omitted license_id: %#v", compute)
	}
	if _, err := json.Marshal(claims["google"]); err != nil {
		t.Fatal(err)
	}
}

func TestComputeMetadataInstanceNameStripProduct(t *testing.T) {
	for _, tc := range []struct {
		name  string
		strip bool
		want  string
	}{
		{name: "default", strip: false, want: "noctaxris-gcp-runtime"},
		{name: "strip", strip: true, want: "compute-runtime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cfg := testServerStrip(t, tc.strip)
			wantHost := tc.want + ".c." + cfg.ProjectID + ".internal"
			for _, path := range []string{
				"/computeMetadata/v1/instance/name",
				"/computeMetadata/v1/instance/hostname",
			} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("Metadata-Flavor", "Google")
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
				}
				if path == "/computeMetadata/v1/instance/name" && rec.Body.String() != tc.want {
					t.Fatalf("name = %q want %q", rec.Body.String(), tc.want)
				}
				if path == "/computeMetadata/v1/instance/hostname" && rec.Body.String() != wantHost {
					t.Fatalf("hostname = %q want %q", rec.Body.String(), wantHost)
				}
			}

			req := httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/?recursive=true", nil)
			req.Header.Set("Metadata-Flavor", "Google")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("recursive status=%d body=%s", rec.Code, rec.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode recursive: %v body=%s", err, rec.Body.String())
			}
			instance, _ := body["instance"].(map[string]any)
			if instance["name"] != tc.want || instance["hostname"] != wantHost {
				t.Fatalf("recursive instance = %#v", instance)
			}
			if strings.Contains(rec.Body.String(), "noctaxris-gcp-runtime") != !tc.strip {
				t.Fatalf("recursive body branding mismatch: strip=%v body=%s", tc.strip, rec.Body.String())
			}

			idReq := httptest.NewRequest(http.MethodGet,
				"/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://service.example&format=full", nil)
			idReq.Header.Set("Metadata-Flavor", "Google")
			idReq.RemoteAddr = "169.254.1.2:4567"
			idRec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(idRec, idReq)
			if idRec.Code != http.StatusOK {
				t.Fatalf("identity status=%d body=%s", idRec.Code, idRec.Body.String())
			}
			jwks, err := jwtutil.MarshalLabOIDCJWKS()
			if err != nil {
				t.Fatal(err)
			}
			claims, err := jwtutil.VerifyCompactRS256(strings.TrimSpace(idRec.Body.String()), jwks)
			if err != nil {
				t.Fatalf("verify identity token: %v", err)
			}
			google, _ := claims["google"].(map[string]any)
			compute, _ := google["compute_engine"].(map[string]any)
			if compute["instance_name"] != tc.want {
				t.Fatalf("compute_engine instance_name = %#v want %q", compute["instance_name"], tc.want)
			}
		})
	}
}

func TestComputeMetadataIdentityErrorsAndPeerGate(t *testing.T) {
	base := "/computeMetadata/v1/instance/service-accounts/default/identity"
	req := httptest.NewRequest(http.MethodGet, base, nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.RemoteAddr = "169.254.1.2:4567"
	rec := httptest.NewRecorder()
	srv, _ := labForensicsServer(t, false, false)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing audience status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, base+"?audience=x&format=bogus", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.RemoteAddr = "169.254.1.2:4567"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, base+"?audience=https://service.example", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-link-local identity status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/project/project-id", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("X-Forwarded-For metadata status=%d body=%s", rec.Code, rec.Body.String())
	}
}
