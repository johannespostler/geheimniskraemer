package main

import (
	"database/sql"
	"embed"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed web
var webFS embed.FS

type server struct {
	db         *sql.DB
	origin     string // external origin, e.g. https://vault.example.com
	wa         *webauthn.WebAuthn
	ceremonies *ceremonyStore
	totpRL     *rateLimiter // per-user limiter for TOTP enrollment attempts; verification of an enrolled secret uses the persistent lockout in checkTOTP
}

func cmdServe(args []string) error {
	fl := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fl.String("listen", "127.0.0.1:8087", "listen address (keep local; put Caddy in front)")
	dbPath := fl.String("db", "gk.db", "path to SQLite database")
	origin := fl.String("origin", "https://localhost", "external origin as seen by browsers (WebAuthn RP origin)")
	proxySecret := fl.String("proxy-secret", os.Getenv("GK_PROXY_SECRET"),
		"shared secret the proxy sends in X-GK-Proxy; required to trust X-Forwarded-For (defaults to $GK_PROXY_SECRET)")
	fl.Parse(args)

	db, err := openDB(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	s, handler, err := newServer(db, *origin, *proxySecret)
	if err != nil {
		return err
	}
	go func() {
		for {
			s.cleanupExpired()
			time.Sleep(time.Hour)
		}
	}()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("gk: listening on http://%s (origin %s, db %s)", *listen, *origin, *dbPath)
	return srv.ListenAndServe()
}

func newServer(db *sql.DB, origin, proxySecret string) (*server, http.Handler, error) {
	wa, err := newWebAuthn(origin)
	if err != nil {
		return nil, nil, err
	}
	s := &server{db: db, origin: origin, wa: wa, ceremonies: newCeremonyStore(),
		totpRL: newRateLimiter(5, 5, "")}
	// Generous for humans (a login is 2-4 requests), hostile to brute force.
	authRL := newRateLimiter(15, 30, proxySecret)

	static, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/register/begin", authRL.wrap(s.handleRegisterBegin))
	mux.HandleFunc("POST /api/register/finish", authRL.wrap(s.handleRegisterFinish))
	mux.HandleFunc("POST /api/login/begin", authRL.wrap(s.handleLoginBegin))
	mux.HandleFunc("POST /api/login/finish", authRL.wrap(s.handleLoginFinish))
	mux.HandleFunc("POST /api/login/totp", authRL.wrap(s.handleLoginTOTP))
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("POST /api/sessions/revoke-all", s.requireAuth(s.handleSignOutEverywhere))
	mux.HandleFunc("POST /api/credentials/vault-key", s.requireAuth(s.handleSetVaultKey))
	mux.HandleFunc("GET /api/credentials", s.requireAuth(s.handleListCredentials))
	mux.HandleFunc("POST /api/credentials/add/begin", s.requireAuth(s.handleAddCredBegin))
	mux.HandleFunc("POST /api/credentials/add/finish", s.requireAuth(s.handleAddCredFinish))
	mux.HandleFunc("POST /api/credentials/rename", s.requireAuth(s.handleRenameCredential))
	mux.HandleFunc("POST /api/credentials/delete", s.requireAuth(s.handleDeleteCredential))
	mux.HandleFunc("POST /api/totp/enroll/begin", s.requireAuth(s.handleTOTPEnrollBegin))
	mux.HandleFunc("POST /api/totp/enroll/finish", s.requireAuth(s.handleTOTPEnrollFinish))
	mux.HandleFunc("POST /api/totp/disable", s.requireAuth(s.handleTOTPDisable))
	mux.HandleFunc("GET /api/trusted-devices", s.requireAuth(s.handleListTrustedDevices))
	mux.HandleFunc("POST /api/trusted-devices/delete", s.requireAuth(s.handleDeleteTrustedDevice))
	mux.HandleFunc("POST /api/recovery", s.requireAuth(s.handleSetRecovery))
	mux.HandleFunc("POST /api/recover/begin", authRL.wrap(s.handleRecoverBegin))
	mux.HandleFunc("POST /api/recover/finish", authRL.wrap(s.handleRecoverFinish))
	mux.HandleFunc("GET /api/entries", s.requireAuth(s.handleListEntries))
	mux.HandleFunc("PUT /api/entries/{id}", s.requireAuth(s.handlePutEntry))
	mux.HandleFunc("DELETE /api/entries/{id}", s.requireAuth(s.handleDeleteEntry))

	return s, securityHeaders(csrfGuard(limitBody(mux))), nil
}

// Request size limits. Nothing the API accepts is large: WebAuthn responses
// are a few KB, wrapped keys 60 bytes, and an entry is capped at maxEntrySize
// (base64 in JSON, hence the factor of two).
const (
	maxBodySize       = 64 * 1024
	maxWrappedKeySize = 128 // IV (12) + AES-256 key (32) + GCM tag (16) = 60; some headroom
	maxUsernameLen    = 64
)

// limitBody caps every request body before any handler or library reads it,
// so no endpoint — in particular none of the unauthenticated ones — can be
// made to buffer an arbitrarily large JSON value.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxBodySize)
		if strings.HasPrefix(r.URL.Path, "/api/entries/") {
			limit = maxEntrySize * 2
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// securityHeaders applies the strict defaults from the plan. TLS/HSTS is
// Caddy's job; everything content-related is set here so the app is safe
// even behind a differently-configured proxy.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "+
				"connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// API responses (wrapped keys, ciphertext) must never land in any
		// browser or intermediary cache.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) cleanupExpired() {
	s.db.Exec(`DELETE FROM sessions WHERE expires_at < unixepoch()`)
	s.db.Exec(`DELETE FROM invites WHERE expires_at < unixepoch()`)
	s.db.Exec(`DELETE FROM trusted_devices WHERE expires_at < unixepoch()`)
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.db.Ping(); err != nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("gk: write response: %v", err)
	}
}
