package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

const (
	loginAttemptWindow        = 15 * time.Minute
	loginAttemptSweep         = time.Minute
	maxLoginAttemptsPerWindow = 1000
	maxLoginAttemptKeys       = 10_000
	maxPaginationOffset       = 10_000
	maxCSVExportRows          = 5_000
	maxCorrectionReasonBytes  = 1_000
	apiRequestTimeout         = 20 * time.Second
)

type config struct {
	env, databaseURL, jwtSecret, cookieDomain string
	allowedIPs, trustedProxies                []netipPrefix
	networkRestricted, secureCookies          bool
	port                                      string
}

// netipPrefix is kept small so configuration parsing is independently testable.
type netipPrefix struct {
	prefix netip.Prefix
}

type contextKey string

const userContextKey contextKey = "user"

type identity struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	FullName string `json:"full_name"`
	Role     string `json:"role"`
	Group    string `json:"group_name"`
}

type app struct {
	cfg            config
	db             *pgxpool.Pool
	logger         *slog.Logger
	loginMu        sync.Mutex
	loginAttempts  map[string][]time.Time
	loginLastSweep time.Time
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	poolConfig, err := pgxpool.ParseConfig(cfg.databaseURL)
	if err != nil {
		logger.Error("configure database pool", "error", err)
		os.Exit(1)
	}
	poolConfig.MaxConns = 10
	poolConfig.MaxConnLifetime = 30 * time.Minute
	poolConfig.MaxConnIdleTime = 5 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		logger.Error("connect to database", "error", err)
		os.Exit(1)
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		logger.Error("database is unavailable", "error", err)
		os.Exit(1)
	}
	if err = migrate(ctx, pool); err != nil {
		logger.Error("apply migrations", "error", err)
		os.Exit(1)
	}
	if err = bootstrapAdmin(ctx, pool, logger); err != nil {
		logger.Error("bootstrap administrator", "error", err)
		os.Exit(1)
	}
	a := &app{cfg: cfg, db: pool, logger: logger, loginAttempts: make(map[string][]time.Time)}
	server := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		logger.Info("API listening", "port", cfg.port, "environment", cfg.env)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server stopped", "error", err)
			stop()
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
}

func loadConfig() (config, error) {
	env := envOr("APP_ENV", "production")
	restricted := env == "production"
	if value, ok := os.LookupEnv("NETWORK_RESTRICTION_ENABLED"); ok {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return config{}, fmt.Errorf("NETWORK_RESTRICTION_ENABLED: %w", err)
		}
		restricted = parsed
	}
	cfg := config{
		env: env, databaseURL: os.Getenv("DATABASE_URL"), jwtSecret: os.Getenv("JWT_SECRET"),
		cookieDomain: os.Getenv("COOKIE_DOMAIN"), port: envOr("API_PORT", "8080"),
		networkRestricted: restricted, secureCookies: env == "production",
	}
	if cfg.databaseURL == "" {
		return config{}, errors.New("DATABASE_URL is required")
	}
	if len(cfg.jwtSecret) < 32 {
		return config{}, errors.New("JWT_SECRET must be at least 32 characters")
	}
	var err error
	cfg.allowedIPs, err = parsePrefixes(os.Getenv("UNIVERSITY_ALLOWED_IPS"))
	if err != nil {
		return config{}, fmt.Errorf("UNIVERSITY_ALLOWED_IPS: %w", err)
	}
	cfg.trustedProxies, err = parsePrefixes(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return config{}, fmt.Errorf("TRUSTED_PROXIES: %w", err)
	}
	if env == "production" && !cfg.networkRestricted {
		return config{}, errors.New("production requires NETWORK_RESTRICTION_ENABLED=true")
	}
	if env == "production" && cfg.networkRestricted && len(cfg.allowedIPs) == 0 {
		return config{}, errors.New("production network restriction requires UNIVERSITY_ALLOWED_IPS")
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func parsePrefixes(raw string) ([]netipPrefix, error) {
	var out []netipPrefix
	for _, item := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			ip, ipErr := netip.ParseAddr(item)
			if ipErr != nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q", item)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		out = append(out, netipPrefix{prefix: prefix.Masked()})
	}
	return out, nil
}

func migrate(ctx context.Context, db *pgxpool.Pool) error {
	if _, err := db.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations(version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	files, err := filepath.Glob("migrations/*.sql")
	if err != nil {
		return err
	}
	if len(files) == 0 {
		files, err = filepath.Glob("../../migrations/*.sql")
		if err != nil {
			return err
		}
	}
	for _, file := range files {
		version := filepath.Base(file)
		var applied bool
		if err := db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)", version).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		content, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		tx, err := db.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, string(content)); err == nil {
			_, err = tx.Exec(ctx, "INSERT INTO schema_migrations(version) VALUES($1)", version)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("%s: %w", version, err)
		}
		if err = tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

func bootstrapAdmin(ctx context.Context, db *pgxpool.Pool, logger *slog.Logger) error {
	username, password, name := os.Getenv("BOOTSTRAP_ADMIN_USERNAME"), os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"), os.Getenv("BOOTSTRAP_ADMIN_FULL_NAME")
	if username == "" && password == "" {
		return nil
	}
	if username == "" || password == "" || name == "" {
		return errors.New("BOOTSTRAP_ADMIN_USERNAME, BOOTSTRAP_ADMIN_PASSWORD and BOOTSTRAP_ADMIN_FULL_NAME must all be set")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	tag, err := db.Exec(ctx, `INSERT INTO users(username,password_hash,full_name,role) VALUES($1,$2,$3,'admin') ON CONFLICT(username) DO NOTHING`, username, hash, name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		logger.Info("initial administrator created", "username", username)
	}
	return nil
}

func (a *app) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.Recoverer)
	r.Use(a.accessLog)
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(a.networkOnly)
		api.Use(requestTimeout(apiRequestTimeout))
		api.Get("/auth/csrf", a.csrfToken)
		api.Post("/auth/login", a.login)
		api.With(a.csrf).Post("/auth/register", a.register)
		api.Group(func(auth chi.Router) {
			auth.Use(a.authenticate)
			auth.Get("/auth/me", a.me)
			auth.With(a.csrf).Post("/auth/logout", a.logout)
			auth.Group(func(student chi.Router) {
				student.Use(requireRole("student"))
				student.Get("/student/dashboard", a.studentDashboard)
				student.Get("/student/attendance", a.studentAttendance)
				student.Get("/student/statistics", a.studentStatistics)
				student.With(a.csrf).Post("/student/attendance/check-in", a.checkIn)
				student.With(a.csrf).Post("/student/attendance/check-out", a.checkOut)
			})
			auth.Group(func(admin chi.Router) {
				admin.Use(requireRole("admin"))
				admin.Get("/admin/dashboard", a.adminDashboard)
				admin.Get("/admin/students", a.listStudents)
				admin.Get("/admin/students/export", a.exportStudents)
				admin.With(a.csrf).Post("/admin/students", a.createStudent)
				admin.Get("/admin/students/{id}", a.getStudent)
				admin.Get("/admin/students/{id}/attendance/daily", a.studentDailyAttendance)
				admin.With(a.csrf).Put("/admin/students/{id}", a.updateStudent)
				admin.With(a.csrf).Patch("/admin/students/{id}/deactivate", a.deactivateStudent)
				admin.With(a.csrf).Post("/admin/students/{id}/reset-password", a.resetPassword)
				admin.Get("/admin/attendance", a.listAttendance)
				admin.With(a.csrf).Patch("/admin/attendance/{id}", a.correctAttendance)
				admin.Get("/admin/reports/export", a.exportAttendance)
				admin.Get("/admin/audit-logs", a.listAuditLogs)
				admin.Get("/admin/audit-logs/export", a.exportAuditLogs)
			})
		})
	})
	return r
}

func requestTimeout(timeout time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (a *app) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		a.logger.Info("http request", "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds(), "request_id", middleware.GetReqID(r.Context()))
	})
}

func clientIP(r *http.Request, trusted []netipPrefix) (netip.Addr, error) {
	remote, err := netip.ParseAddr(strings.TrimSpace(strings.Split(r.RemoteAddr, ":")[0]))
	if err != nil {
		host, _, splitErr := net.SplitHostPort(r.RemoteAddr)
		if splitErr != nil {
			return netip.Addr{}, err
		}
		remote, err = netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	remote = remote.Unmap()
	if !containsIP(trusted, remote) {
		return remote, nil
	}
	chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	if len(chain) == 1 && strings.TrimSpace(chain[0]) == "" {
		return remote, nil
	}
	hops := make([]netip.Addr, 0, len(chain))
	for _, hop := range chain {
		ip, parseErr := netip.ParseAddr(strings.TrimSpace(hop))
		if parseErr != nil {
			return netip.Addr{}, errors.New("invalid forwarded client IP")
		}
		hops = append(hops, ip.Unmap())
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !containsIP(trusted, hops[i]) {
			return hops[i], nil
		}
	}
	return netip.Addr{}, errors.New("forwarded chain contains no untrusted client IP")
}

func containsIP(prefixes []netipPrefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		candidate := ip
		prefix := p.prefix
		if candidate.Is4In6() {
			candidate = candidate.Unmap()
		}
		if prefix.Addr().Is4In6() && candidate.Is4() {
			candidate = candidate.Unmap()
		}
		if prefix.Contains(candidate) {
			return true
		}
	}
	return false
}

func (a *app) networkOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.cfg.networkRestricted {
			next.ServeHTTP(w, r)
			return
		}
		ip, err := clientIP(r, a.cfg.trustedProxies)
		if err != nil || !containsIP(a.cfg.allowedIPs, ip) {
			a.logger.Warn("site access rejected by network policy", "remote_addr", r.RemoteAddr, "path", r.URL.Path, "error", err)
			writeError(w, http.StatusForbidden, "this site is only available on the university network")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("attendance_session")
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		claims := jwt.RegisteredClaims{}
		token, err := jwt.ParseWithClaims(cookie.Value, &claims, func(token *jwt.Token) (any, error) { return []byte(a.cfg.jwtSecret), nil }, jwt.WithValidMethods([]string{"HS256"}))
		if err != nil || !token.Valid || claims.Subject == "" {
			writeError(w, http.StatusUnauthorized, "session expired")
			return
		}
		id, err := uuid.Parse(claims.Subject)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid session")
			return
		}
		var u identity
		err = a.db.QueryRow(r.Context(), `SELECT id::text,username,full_name,role,group_name FROM users WHERE id=$1 AND is_active`, id).Scan(&u.ID, &u.Username, &u.FullName, &u.Role, &u.Group)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "account is unavailable")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey, u)))
	})
}

func requireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := r.Context().Value(userContextKey).(identity)
			if !ok || u.Role != role {
				writeError(w, http.StatusForbidden, "insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (a *app) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, e1 := r.Cookie("attendance_csrf")
		header := r.Header.Get("X-CSRF-Token")
		if e1 != nil || header == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) != 1 {
			writeError(w, http.StatusForbidden, "CSRF validation failed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	ip, _ := clientIP(r, a.cfg.trustedProxies)
	key := ip.String()
	if !a.allowLogin(key) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	var input struct{ Username, Password string }
	if !decodeJSON(w, r, &input) {
		return
	}
	var id, username, fullName, role, group, hash string
	err := a.db.QueryRow(r.Context(), `SELECT id::text,username,full_name,role,group_name,password_hash FROM users WHERE username=$1 AND is_active`, strings.TrimSpace(input.Username)).Scan(&id, &username, &fullName, &role, &group, &hash)
	if err != nil || !verifyPassword(hash, input.Password) {
		a.logger.Warn("login failed", "username", strings.TrimSpace(input.Username), "client_ip", key)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	a.clearLogin(key)
	expiry := time.Now().Add(12 * time.Hour)
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: id, ExpiresAt: jwt.NewNumericDate(expiry), IssuedAt: jwt.NewNumericDate(time.Now())})
	signed, err := token.SignedString([]byte(a.cfg.jwtSecret))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	csrfToken := make([]byte, 32)
	if _, err = rand.Read(csrfToken); err != nil {
		writeError(w, 500, "could not create session")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "attendance_session", Value: signed, Path: "/", Domain: a.cfg.cookieDomain, Expires: expiry, HttpOnly: true, Secure: a.cfg.secureCookies, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: "attendance_csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Domain: a.cfg.cookieDomain, Expires: expiry, HttpOnly: false, Secure: a.cfg.secureCookies, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]any{"user": identity{ID: id, Username: username, FullName: fullName, Role: role, Group: group}})
}

func (a *app) csrfToken(w http.ResponseWriter, r *http.Request) {
	if err := a.setCSRFCookie(w); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create CSRF token")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) setCSRFCookie(w http.ResponseWriter) error {
	csrfToken := make([]byte, 32)
	if _, err := rand.Read(csrfToken); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "attendance_csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Domain: a.cfg.cookieDomain, Secure: a.cfg.secureCookies, SameSite: http.SameSiteStrictMode})
	return nil
}

func (a *app) register(w http.ResponseWriter, r *http.Request) {
	ip, err := clientIP(r, a.cfg.trustedProxies)
	if err != nil {
		a.logger.Warn("registration rejected: could not determine client IP", "remote_addr", r.RemoteAddr, "error", err)
		writeError(w, http.StatusBadRequest, "could not process registration")
		return
	}
	if !a.allowLogin("register:" + ip.String()) {
		writeError(w, http.StatusTooManyRequests, "too many registration attempts; try again later")
		return
	}
	var in studentInput
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	in.FullName = strings.TrimSpace(in.FullName)
	in.Group = strings.TrimSpace(in.Group)
	if err := validateStudentProfile(in.Username, in.FullName, in.Group); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var id string
	err = a.db.QueryRow(r.Context(), `INSERT INTO users(username,password_hash,full_name,role,group_name) VALUES($1,$2,$3,'student',$4) RETURNING id::text`, in.Username, hash, in.FullName, in.Group).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "username is unavailable")
			return
		}
		a.logger.Error("student self-registration failed", "client_ip", ip.String(), "error", err)
		writeError(w, http.StatusInternalServerError, "could not create student account")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (a *app) allowLogin(key string) bool {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	now := time.Now()
	if a.loginAttempts == nil {
		a.loginAttempts = make(map[string][]time.Time)
	}
	if now.Sub(a.loginLastSweep) >= loginAttemptSweep {
		for currentKey, attempts := range a.loginAttempts {
			recent := attempts[:0]
			for _, attempt := range attempts {
				if now.Sub(attempt) < loginAttemptWindow {
					recent = append(recent, attempt)
				}
			}
			if len(recent) == 0 {
				delete(a.loginAttempts, currentKey)
			} else {
				a.loginAttempts[currentKey] = recent
			}
		}
		a.loginLastSweep = now
	}
	attempts, exists := a.loginAttempts[key]
	recent := attempts[:0]
	for _, attempt := range attempts {
		if now.Sub(attempt) < loginAttemptWindow {
			recent = append(recent, attempt)
		}
	}
	if len(recent) >= maxLoginAttemptsPerWindow {
		a.loginAttempts[key] = recent
		return false
	}
	if !exists && len(a.loginAttempts) >= maxLoginAttemptKeys {
		return false
	}
	a.loginAttempts[key] = append(recent, now)
	return true
}
func (a *app) clearLogin(key string) {
	a.loginMu.Lock()
	delete(a.loginAttempts, key)
	a.loginMu.Unlock()
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{"attendance_session", "attendance_csrf"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", Domain: a.cfg.cookieDomain, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: name == "attendance_session", Secure: a.cfg.secureCookies, SameSite: http.SameSiteStrictMode})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"user": currentUser(r)})
}

func hashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("password must be at least 12 characters")
	}
	if len(password) > 1024 {
		return "", errors.New("password must be at most 1024 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=2$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}
func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return false
	}
	var memory, iterations, parallel uint32
	for _, param := range params {
		kv := strings.SplitN(param, "=", 2)
		if len(kv) != 2 {
			return false
		}
		v, e := strconv.ParseUint(kv[1], 10, 32)
		if e != nil {
			return false
		}
		switch kv[0] {
		case "m":
			memory = uint32(v)
		case "t":
			iterations = uint32(v)
		case "p":
			parallel = uint32(v)
		}
	}
	salt, e := base64.RawStdEncoding.DecodeString(parts[4])
	if e != nil {
		return false
	}
	expected, e := base64.RawStdEncoding.DecodeString(parts[5])
	if e != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallel), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func (a *app) studentDashboard(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var activeID *string
	var checkIn, checkOut *time.Time
	_ = a.db.QueryRow(r.Context(), `SELECT id::text,check_in_at FROM attendance_sessions WHERE user_id=$1 AND check_out_at IS NULL`, u.ID).Scan(&activeID, &checkIn)
	if activeID == nil {
		var lastIn, lastOut *time.Time
		_ = a.db.QueryRow(r.Context(), `SELECT max(check_in_at),max(check_out_at) FROM attendance_sessions WHERE user_id=$1 AND (check_in_at AT TIME ZONE 'Asia/Almaty')::date=(now() AT TIME ZONE 'Asia/Almaty')::date`, u.ID).Scan(&lastIn, &lastOut)
		checkIn, checkOut = lastIn, lastOut
	} else {
		_ = a.db.QueryRow(r.Context(), `SELECT max(check_out_at) FROM attendance_sessions WHERE user_id=$1 AND check_out_at IS NOT NULL AND (check_out_at AT TIME ZONE 'Asia/Almaty')::date=(now() AT TIME ZONE 'Asia/Almaty')::date`, u.ID).Scan(&checkOut)
	}
	var total int64
	err := a.db.QueryRow(r.Context(), `WITH bounds AS (
		SELECT date_trunc('day',now() AT TIME ZONE 'Asia/Almaty') AT TIME ZONE 'Asia/Almaty' AS start_at,
		       (date_trunc('day',now() AT TIME ZONE 'Asia/Almaty')+interval '1 day') AT TIME ZONE 'Asia/Almaty' AS end_at
	)
	SELECT COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,b.end_at)-GREATEST(s.check_in_at,b.start_at)))),0)::bigint
	FROM attendance_sessions s CROSS JOIN bounds b
	WHERE s.user_id=$1 AND s.check_out_at IS NOT NULL AND s.check_in_at < b.end_at AND s.check_out_at > b.start_at`, u.ID).Scan(&total)
	if err != nil {
		writeError(w, 500, "could not load today's attendance total")
		return
	}
	status := "outside"
	if activeID != nil {
		status = "present"
	} else if checkOut != nil {
		status = "completed"
	}
	writeJSON(w, 200, map[string]any{"user": u, "status": status, "active_session": activeID != nil, "check_in_at": checkIn, "check_out_at": checkOut, "today_seconds": total, "server_time": time.Now().UTC()})
}

func (a *app) studentAttendance(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id::text,check_in_at,check_out_at FROM attendance_sessions WHERE user_id=$1 ORDER BY check_in_at DESC LIMIT $2 OFFSET $3`, u.ID, limit, offset)
	if err != nil {
		writeError(w, 500, "could not load attendance")
		return
	}
	defer rows.Close()
	result := make([]session, 0)
	for rows.Next() {
		var s session
		if err = rows.Scan(&s.ID, &s.CheckIn, &s.CheckOut); err != nil {
			writeError(w, 500, "could not load attendance")
			return
		}
		s.DurationSeconds = duration(s.CheckIn, s.CheckOut)
		result = append(result, s)
	}
	if err = rows.Err(); err != nil {
		writeError(w, 500, "could not load attendance")
		return
	}
	rows.Close()
	var total int64
	err = a.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM attendance_sessions WHERE user_id=$1`, u.ID).Scan(&total)
	if err != nil {
		writeError(w, 500, "could not count attendance")
		return
	}
	writeJSON(w, 200, map[string]any{"items": result, "limit": limit, "offset": offset, "total": total})
}

type session struct {
	ID              string     `json:"id"`
	UserID          string     `json:"user_id,omitempty"`
	FullName        string     `json:"full_name,omitempty"`
	Username        string     `json:"username,omitempty"`
	Group           string     `json:"group_name,omitempty"`
	CheckIn         time.Time  `json:"check_in_at"`
	CheckOut        *time.Time `json:"check_out_at"`
	DurationSeconds int64      `json:"duration_seconds"`
	Incomplete      bool       `json:"incomplete"`
}

func duration(start time.Time, end *time.Time) int64 {
	if end == nil {
		return 0
	}
	d := int64(end.Sub(start).Seconds())
	if d < 0 {
		return 0
	}
	return d
}

func (a *app) studentStatistics(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	rows, err := a.db.Query(r.Context(), `WITH days AS (
		SELECT ((now() AT TIME ZONE 'Asia/Almaty')::date-day_offset)::date AS day
		FROM generate_series(0,30) AS series(day_offset)
	), bounds AS (
		SELECT day,day::timestamp AT TIME ZONE 'Asia/Almaty' AS start_at,(day+1)::timestamp AT TIME ZONE 'Asia/Almaty' AS end_at
		FROM days
	)
	SELECT b.day,COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,b.end_at)-GREATEST(s.check_in_at,b.start_at)))),0)::bigint
	FROM bounds b
	LEFT JOIN attendance_sessions s ON s.user_id=$1 AND s.check_out_at IS NOT NULL AND s.check_in_at < b.end_at AND s.check_out_at > b.start_at
	GROUP BY b.day ORDER BY b.day`, u.ID)
	if err != nil {
		writeError(w, 500, "could not load statistics")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var day time.Time
		var seconds int64
		if err = rows.Scan(&day, &seconds); err != nil {
			writeError(w, 500, "could not load statistics")
			return
		}
		items = append(items, map[string]any{"date": day.Format("2006-01-02"), "seconds": seconds})
	}
	var weekly, monthly int64
	err = a.db.QueryRow(r.Context(), `WITH bounds AS (
		SELECT now()-interval '7 days' AS week_start,
		       date_trunc('month', now() AT TIME ZONE 'Asia/Almaty') AT TIME ZONE 'Asia/Almaty' AS month_start
	)
	SELECT
		COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,now())-GREATEST(s.check_in_at,b.week_start)))) FILTER (WHERE s.check_out_at > b.week_start),0)::bigint,
		COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,now())-GREATEST(s.check_in_at,b.month_start)))) FILTER (WHERE s.check_out_at > b.month_start),0)::bigint
	FROM attendance_sessions s CROSS JOIN bounds b
	WHERE s.user_id=$1 AND s.check_out_at IS NOT NULL
	  AND s.check_out_at > LEAST(b.week_start,b.month_start) AND s.check_in_at < now()`, u.ID).Scan(&weekly, &monthly)
	if err != nil {
		writeError(w, 500, "could not load statistics")
		return
	}
	writeJSON(w, 200, map[string]any{"days": items, "weekly_seconds": weekly, "monthly_seconds": monthly})
}

func (a *app) checkIn(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	id := uuid.NewString()
	now := time.Now().UTC()
	_, err := a.db.Exec(r.Context(), `INSERT INTO attendance_sessions(id,user_id,check_in_at) VALUES($1,$2,$3)`, id, u.ID, now)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			writeError(w, http.StatusConflict, "you already have an active attendance session")
			return
		}
		writeError(w, 500, "could not check in")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "check_in_at": now, "status": "present"})
}
func (a *app) checkOut(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var id string
	var in time.Time
	now := time.Now().UTC()
	err := a.db.QueryRow(r.Context(), `UPDATE attendance_sessions SET check_out_at=$2,updated_at=$2 WHERE user_id=$1 AND check_out_at IS NULL RETURNING id::text,check_in_at`, u.ID, now).Scan(&id, &in)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusConflict, "there is no active attendance session")
		return
	}
	if err != nil {
		writeError(w, 500, "could not check out")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "check_in_at": in, "check_out_at": now, "duration_seconds": int64(now.Sub(in).Seconds()), "status": "completed"})
}

func (a *app) adminDashboard(w http.ResponseWriter, r *http.Request) {
	var registered, present, completed, incomplete int64
	var seconds, monthSeconds int64
	err := a.db.QueryRow(r.Context(), `SELECT COUNT(*) FILTER(WHERE role='student' AND is_active),COUNT(*) FILTER(WHERE role='student' AND is_active AND EXISTS(SELECT 1 FROM attendance_sessions s WHERE s.user_id=users.id AND s.check_out_at IS NULL)),COUNT(*) FILTER(WHERE role='student' AND is_active AND EXISTS(SELECT 1 FROM attendance_sessions s WHERE s.user_id=users.id AND s.check_out_at IS NOT NULL AND (s.check_out_at AT TIME ZONE 'Asia/Almaty')::date=(now() AT TIME ZONE 'Asia/Almaty')::date)),0 FROM users`).Scan(&registered, &present, &completed, &incomplete)
	if err != nil {
		writeError(w, 500, "could not load dashboard")
		return
	}
	err = a.db.QueryRow(r.Context(), `WITH bounds AS (
		SELECT date_trunc('day',now() AT TIME ZONE 'Asia/Almaty') AT TIME ZONE 'Asia/Almaty' AS start_at,
		       (date_trunc('day',now() AT TIME ZONE 'Asia/Almaty')+interval '1 day') AT TIME ZONE 'Asia/Almaty' AS end_at
	)
	SELECT COUNT(*) FROM attendance_sessions s CROSS JOIN bounds b
	WHERE s.check_out_at IS NULL AND s.check_in_at < b.end_at AND now() > b.start_at`).Scan(&incomplete)
	if err == nil {
		err = a.db.QueryRow(r.Context(), `WITH bounds AS (
			SELECT date_trunc('day',now() AT TIME ZONE 'Asia/Almaty') AT TIME ZONE 'Asia/Almaty' AS start_at,
			       (date_trunc('day',now() AT TIME ZONE 'Asia/Almaty')+interval '1 day') AT TIME ZONE 'Asia/Almaty' AS end_at
		)
		SELECT COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,b.end_at)-GREATEST(s.check_in_at,b.start_at)))),0)::bigint
		FROM attendance_sessions s CROSS JOIN bounds b
		WHERE s.check_out_at IS NOT NULL AND s.check_in_at < b.end_at AND s.check_out_at > b.start_at`).Scan(&seconds)
	}
	if err != nil {
		writeError(w, 500, "could not load dashboard")
		return
	}
	err = a.db.QueryRow(r.Context(), `WITH bounds AS (
		SELECT date_trunc('month',now() AT TIME ZONE 'Asia/Almaty') AT TIME ZONE 'Asia/Almaty' AS start_at
	)
	SELECT COALESCE(SUM(EXTRACT(EPOCH FROM (LEAST(s.check_out_at,now())-GREATEST(s.check_in_at,b.start_at)))),0)::bigint
	FROM attendance_sessions s CROSS JOIN bounds b
	WHERE s.check_out_at IS NOT NULL AND s.check_out_at > b.start_at AND s.check_in_at < now()`).Scan(&monthSeconds)
	if err != nil {
		writeError(w, 500, "could not load dashboard")
		return
	}
	writeJSON(w, 200, map[string]any{"total_students": registered, "currently_present": present, "completed_today": completed, "incomplete_today": incomplete, "attendance_seconds_today": seconds, "attendance_seconds_month": monthSeconds})
}

type studentInput struct {
	Username string `json:"username"`
	FullName string `json:"full_name"`
	Group    string `json:"group_name"`
	Password string `json:"password"`
}

func (a *app) listStudents(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	rows, err := a.db.Query(r.Context(), `SELECT id::text,username,full_name,group_name,is_active,created_at FROM users WHERE role='student' AND ($1='' OR username ILIKE '%'||$1||'%' OR full_name ILIKE '%'||$1||'%') AND ($2='' OR group_name=$2) ORDER BY full_name LIMIT $3 OFFSET $4`, search, group, limit, offset)
	if err != nil {
		writeError(w, 500, "could not load students")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, username, name, groupName string
		var active bool
		var created time.Time
		if err = rows.Scan(&id, &username, &name, &groupName, &active, &created); err != nil {
			writeError(w, 500, "could not load students")
			return
		}
		items = append(items, map[string]any{"id": id, "username": username, "full_name": name, "group_name": groupName, "is_active": active, "created_at": created})
	}
	if err = rows.Err(); err != nil {
		writeError(w, 500, "could not load students")
		return
	}
	rows.Close()
	var total int64
	err = a.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM users WHERE role='student' AND ($1='' OR username ILIKE '%'||$1||'%' OR full_name ILIKE '%'||$1||'%') AND ($2='' OR group_name=$2)`, search, group).Scan(&total)
	if err != nil {
		writeError(w, 500, "could not count students")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset, "total": total})
}
func (a *app) createStudent(w http.ResponseWriter, r *http.Request) {
	var in studentInput
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	in.FullName = strings.TrimSpace(in.FullName)
	if err := validateStudentProfile(in.Username, in.FullName, in.Group); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	var id string
	err = a.db.QueryRow(r.Context(), `INSERT INTO users(username,password_hash,full_name,role,group_name) VALUES($1,$2,$3,'student',$4) RETURNING id::text`, in.Username, hash, in.FullName, strings.TrimSpace(in.Group)).Scan(&id)
	if err != nil {
		writeError(w, 409, "username already exists or student is invalid")
		return
	}
	writeJSON(w, 201, map[string]string{"id": id})
}
func (a *app) getStudent(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	var result map[string]any
	var name, username, group string
	var active bool
	err := a.db.QueryRow(r.Context(), `SELECT username,full_name,group_name,is_active FROM users WHERE id=$1 AND role='student'`, id).Scan(&username, &name, &group, &active)
	if err != nil {
		writeError(w, 404, "student not found")
		return
	}
	result = map[string]any{"id": id.String(), "username": username, "full_name": name, "group_name": group, "is_active": active}
	writeJSON(w, 200, result)
}
func (a *app) studentDailyAttendance(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	date := r.URL.Query().Get("date")
	if !validDateFilter(w, date) {
		return
	}
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	rows, err := a.db.Query(r.Context(), `WITH student_sessions AS (
		SELECT id,check_in_at,LEAST(COALESCE(check_out_at,now()),now()) AS attended_until
		FROM attendance_sessions WHERE user_id=$1
	), bounds AS (
		SELECT
			CASE WHEN $2='' THEN COALESCE(MIN((check_in_at AT TIME ZONE 'Asia/Almaty')::date),(now() AT TIME ZONE 'Asia/Almaty')::date) ELSE $2::date END AS first_day,
			CASE WHEN $2='' THEN (now() AT TIME ZONE 'Asia/Almaty')::date ELSE $2::date END AS last_day
		FROM student_sessions
	), days AS (
		SELECT generate_series(first_day::timestamp,last_day::timestamp,interval '1 day')::date AS day
		FROM bounds WHERE first_day<=last_day
	), daily AS (
		SELECT d.day,
			SUM(EXTRACT(EPOCH FROM (
				LEAST(s.attended_until,((d.day+1)::timestamp AT TIME ZONE 'Asia/Almaty'))-
				GREATEST(s.check_in_at,(d.day::timestamp AT TIME ZONE 'Asia/Almaty'))
			)))::bigint AS duration_seconds,
			COUNT(s.id)::bigint AS session_count
		FROM days d
		JOIN student_sessions s
			ON s.check_in_at<((d.day+1)::timestamp AT TIME ZONE 'Asia/Almaty')
			AND s.attended_until>(d.day::timestamp AT TIME ZONE 'Asia/Almaty')
			AND s.attended_until>s.check_in_at
		GROUP BY d.day
	)
	SELECT TO_CHAR(day,'YYYY-MM-DD'),duration_seconds,session_count,COUNT(*) OVER()
	FROM daily ORDER BY day DESC LIMIT $3 OFFSET $4`, id, date, limit, offset)
	if err != nil {
		writeError(w, 500, "could not load daily attendance")
		return
	}
	defer rows.Close()
	type dailyAttendance struct {
		Date            string `json:"date"`
		DurationSeconds int64  `json:"duration_seconds"`
		SessionCount    int64  `json:"session_count"`
	}
	items := []dailyAttendance{}
	var total int64
	for rows.Next() {
		var item dailyAttendance
		if err = rows.Scan(&item.Date, &item.DurationSeconds, &item.SessionCount, &total); err != nil {
			writeError(w, 500, "could not load daily attendance")
			return
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		writeError(w, 500, "could not load daily attendance")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset, "total": total})
}
func (a *app) updateStudent(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	var in studentInput
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	in.FullName = strings.TrimSpace(in.FullName)
	if err := validateStudentProfile(in.Username, in.FullName, in.Group); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE users SET username=$2,full_name=$3,group_name=$4,updated_at=now() WHERE id=$1 AND role='student'`, id, strings.TrimSpace(in.Username), strings.TrimSpace(in.FullName), strings.TrimSpace(in.Group))
	if err != nil {
		writeError(w, 409, "could not update student; username may already exist")
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, 404, "student not found")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "updated"})
}
func (a *app) deactivateStudent(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	var hasActiveSession bool
	err := a.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM attendance_sessions WHERE user_id=$1 AND check_out_at IS NULL)`, id).Scan(&hasActiveSession)
	if err != nil {
		writeError(w, 500, "could not check student attendance state")
		return
	}
	if hasActiveSession {
		writeError(w, http.StatusConflict, "student has an active attendance session; resolve it before deactivation")
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE users SET is_active=false,updated_at=now() WHERE id=$1 AND role='student'`, id)
	if err != nil || tag.RowsAffected() == 0 {
		writeError(w, 404, "student not found")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deactivated"})
}
func (a *app) resetPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	tag, err := a.db.Exec(r.Context(), `UPDATE users SET password_hash=$2,updated_at=now() WHERE id=$1 AND role='student'`, id, hash)
	if err != nil || tag.RowsAffected() == 0 {
		writeError(w, 404, "student not found")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "password reset"})
}

func (a *app) listAttendance(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	date := r.URL.Query().Get("date")
	if !validDateFilter(w, date) {
		return
	}
	student := r.URL.Query().Get("student_id")
	group := r.URL.Query().Get("group")
	rows, err := a.db.Query(r.Context(), `SELECT s.id::text,u.id::text,u.full_name,u.username,u.group_name,s.check_in_at,s.check_out_at FROM attendance_sessions s JOIN users u ON u.id=s.user_id WHERE ($1='' OR (s.check_in_at AT TIME ZONE 'Asia/Almaty')::date=$1::date) AND ($2='' OR u.id::text=$2) AND ($3='' OR u.group_name=$3) ORDER BY s.check_in_at DESC LIMIT $4 OFFSET $5`, date, student, group, limit, offset)
	if err != nil {
		writeError(w, 500, "could not load attendance")
		return
	}
	defer rows.Close()
	items := []session{}
	for rows.Next() {
		var s session
		if err = rows.Scan(&s.ID, &s.UserID, &s.FullName, &s.Username, &s.Group, &s.CheckIn, &s.CheckOut); err != nil {
			writeError(w, 500, "could not load attendance")
			return
		}
		s.DurationSeconds = duration(s.CheckIn, s.CheckOut)
		s.Incomplete = s.CheckOut == nil
		items = append(items, s)
	}
	if err = rows.Err(); err != nil {
		writeError(w, 500, "could not load attendance")
		return
	}
	rows.Close()
	var total int64
	err = a.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM attendance_sessions s JOIN users u ON u.id=s.user_id WHERE ($1='' OR (s.check_in_at AT TIME ZONE 'Asia/Almaty')::date=$1::date) AND ($2='' OR u.id::text=$2) AND ($3='' OR u.group_name=$3)`, date, student, group).Scan(&total)
	if err != nil {
		writeError(w, 500, "could not count attendance")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset, "total": total})
}
func (a *app) correctAttendance(w http.ResponseWriter, r *http.Request) {
	id, ok := validID(w, r)
	if !ok {
		return
	}
	var in struct {
		CheckInAt  *time.Time      `json:"check_in_at"`
		CheckOutAt json.RawMessage `json:"check_out_at"`
		Reason     string          `json:"reason"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" {
		writeError(w, 400, "a correction reason is required")
		return
	}
	if len(in.Reason) > maxCorrectionReasonBytes {
		writeError(w, http.StatusBadRequest, "correction reason must be 1000 bytes or fewer")
		return
	}
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeError(w, 500, "could not correct attendance")
		return
	}
	defer tx.Rollback(r.Context())
	var userID string
	var oldIn time.Time
	var oldOut *time.Time
	err = tx.QueryRow(r.Context(), `SELECT user_id::text,check_in_at,check_out_at FROM attendance_sessions WHERE id=$1 FOR UPDATE`, id).Scan(&userID, &oldIn, &oldOut)
	if err != nil {
		writeError(w, 404, "attendance session not found")
		return
	}
	newIn := oldIn
	if in.CheckInAt != nil {
		newIn = in.CheckInAt.UTC()
	}
	newOut := oldOut
	if len(in.CheckOutAt) > 0 {
		if string(in.CheckOutAt) == "null" {
			newOut = nil
		} else {
			var value time.Time
			if err := json.Unmarshal(in.CheckOutAt, &value); err != nil {
				writeError(w, 400, "check_out_at must be an RFC3339 timestamp or null")
				return
			}
			value = value.UTC()
			newOut = &value
		}
	}
	if newOut != nil && newOut.Before(newIn) {
		writeError(w, 400, "check-out cannot be before check-in")
		return
	}
	oldJSON, _ := json.Marshal(map[string]any{"check_in_at": oldIn, "check_out_at": oldOut})
	newJSON, _ := json.Marshal(map[string]any{"check_in_at": newIn, "check_out_at": newOut, "reason": in.Reason})
	_, err = tx.Exec(r.Context(), `UPDATE attendance_sessions SET check_in_at=$2,check_out_at=$3,updated_at=now() WHERE id=$1`, id, newIn, newOut)
	if err == nil {
		admin := currentUser(r)
		_, err = tx.Exec(r.Context(), `INSERT INTO audit_logs(admin_user_id,action,target_user_id,old_values,new_values) VALUES($1,'attendance.corrected',$2,$3::jsonb,$4::jsonb)`, admin.ID, userID, string(oldJSON), string(newJSON))
	}
	if err != nil {
		writeError(w, 409, "could not save correction; it may conflict with an active session")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, 500, "could not save correction")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "corrected"})
}
func (a *app) exportAttendance(w http.ResponseWriter, r *http.Request) {
	date := r.URL.Query().Get("date")
	if !validDateFilter(w, date) {
		return
	}
	group := r.URL.Query().Get("group")
	student := r.URL.Query().Get("student_id")
	if !a.checkExportSize(w, r, `SELECT COUNT(*) FROM attendance_sessions s JOIN users u ON u.id=s.user_id WHERE ($1='' OR (s.check_in_at AT TIME ZONE 'Asia/Almaty')::date=$1::date) AND ($2='' OR u.group_name=$2) AND ($3='' OR u.id::text=$3)`, date, group, student) {
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT s.id::text,u.id::text,u.full_name,u.username,u.group_name,s.check_in_at,s.check_out_at,s.created_at,s.updated_at FROM attendance_sessions s JOIN users u ON u.id=s.user_id WHERE ($1='' OR (s.check_in_at AT TIME ZONE 'Asia/Almaty')::date=$1::date) AND ($2='' OR u.group_name=$2) AND ($3='' OR u.id::text=$3) ORDER BY s.check_in_at DESC LIMIT $4`, date, group, student, maxCSVExportRows)
	if err != nil {
		writeError(w, 500, "could not export attendance")
		return
	}
	defer rows.Close()
	setCSVDownloadHeaders(w, "attendance.csv")
	writer := csv.NewWriter(w)
	if err := writeSafeCSVRow(writer, "Attendance ID", "Student ID", "Student", "Username", "Group", "Check in (Asia/Almaty)", "Check out (Asia/Almaty)", "Duration seconds", "Incomplete", "Created at (Asia/Almaty)", "Updated at (Asia/Almaty)"); err != nil {
		a.logger.Error("could not write attendance export", "error", err)
		return
	}
	for rows.Next() {
		var sessionID, studentID, name, username, groupName string
		var in, created, updated time.Time
		var out *time.Time
		if err = rows.Scan(&sessionID, &studentID, &name, &username, &groupName, &in, &out, &created, &updated); err != nil {
			a.logger.Error("could not scan attendance export row", "error", err)
			return
		}
		outText := ""
		if out != nil {
			outText = out.In(almaty()).Format(time.RFC3339)
		}
		durationSeconds := int64(0)
		if out != nil {
			durationSeconds = duration(in, out)
		}
		if err = writeSafeCSVRow(writer, sessionID, studentID, name, username, groupName, in.In(almaty()).Format(time.RFC3339), outText, strconv.FormatInt(durationSeconds, 10), strconv.FormatBool(out == nil), created.In(almaty()).Format(time.RFC3339), updated.In(almaty()).Format(time.RFC3339)); err != nil {
			a.logger.Error("could not write attendance export row", "error", err)
			return
		}
	}
	if err = rows.Err(); err != nil {
		a.logger.Error("could not read attendance export rows", "error", err)
		return
	}
	writer.Flush()
	if err = writer.Error(); err != nil {
		a.logger.Error("could not finish attendance export", "error", err)
	}
}

func (a *app) exportStudents(w http.ResponseWriter, r *http.Request) {
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	if !a.checkExportSize(w, r, `SELECT COUNT(*) FROM users WHERE role='student' AND ($1='' OR username ILIKE '%'||$1||'%' OR full_name ILIKE '%'||$1||'%') AND ($2='' OR group_name=$2)`, search, group) {
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id::text,username,full_name,group_name,is_active,created_at,updated_at FROM users WHERE role='student' AND ($1='' OR username ILIKE '%'||$1||'%' OR full_name ILIKE '%'||$1||'%') AND ($2='' OR group_name=$2) ORDER BY full_name,username LIMIT $3`, search, group, maxCSVExportRows)
	if err != nil {
		writeError(w, 500, "could not export students")
		return
	}
	defer rows.Close()
	setCSVDownloadHeaders(w, "students.csv")
	writer := csv.NewWriter(w)
	if err = writeSafeCSVRow(writer, "Student ID", "Username", "Full name", "Group", "Status", "Created at (Asia/Almaty)", "Updated at (Asia/Almaty)"); err != nil {
		a.logger.Error("could not write student export", "error", err)
		return
	}
	for rows.Next() {
		var id, username, name, groupName string
		var active bool
		var created, updated time.Time
		if err = rows.Scan(&id, &username, &name, &groupName, &active, &created, &updated); err != nil {
			a.logger.Error("could not scan student export row", "error", err)
			return
		}
		status := "Inactive"
		if active {
			status = "Active"
		}
		if err = writeSafeCSVRow(writer, id, username, name, groupName, status, created.In(almaty()).Format(time.RFC3339), updated.In(almaty()).Format(time.RFC3339)); err != nil {
			a.logger.Error("could not write student export row", "error", err)
			return
		}
	}
	if err = rows.Err(); err != nil {
		a.logger.Error("could not read student export rows", "error", err)
		return
	}
	writer.Flush()
	if err = writer.Error(); err != nil {
		a.logger.Error("could not finish student export", "error", err)
	}
}

func (a *app) exportAuditLogs(w http.ResponseWriter, r *http.Request) {
	if !a.checkExportSize(w, r, `SELECT COUNT(*) FROM audit_logs`) {
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT l.id::text,l.admin_user_id::text,a.username,a.full_name,l.action,COALESCE(l.target_user_id::text,''),COALESCE(t.username,''),COALESCE(t.full_name,''),l.old_values::text,l.new_values::text,l.created_at FROM audit_logs l JOIN users a ON a.id=l.admin_user_id LEFT JOIN users t ON t.id=l.target_user_id ORDER BY l.created_at DESC,l.id DESC LIMIT $1`, maxCSVExportRows)
	if err != nil {
		writeError(w, 500, "could not export audit logs")
		return
	}
	defer rows.Close()
	setCSVDownloadHeaders(w, "audit-logs.csv")
	writer := csv.NewWriter(w)
	if err = writeSafeCSVRow(writer, "Audit ID", "Administrator ID", "Administrator username", "Administrator name", "Action", "Target student ID", "Target username", "Target name", "Old values JSON", "New values JSON", "Created at (Asia/Almaty)"); err != nil {
		a.logger.Error("could not write audit export", "error", err)
		return
	}
	for rows.Next() {
		var id, adminID, adminUsername, adminName, action, targetID, targetUsername, targetName, oldValues, newValues string
		var created time.Time
		if err = rows.Scan(&id, &adminID, &adminUsername, &adminName, &action, &targetID, &targetUsername, &targetName, &oldValues, &newValues, &created); err != nil {
			a.logger.Error("could not scan audit export row", "error", err)
			return
		}
		if err = writeSafeCSVRow(writer, id, adminID, adminUsername, adminName, action, targetID, targetUsername, targetName, oldValues, newValues, created.In(almaty()).Format(time.RFC3339)); err != nil {
			a.logger.Error("could not write audit export row", "error", err)
			return
		}
	}
	if err = rows.Err(); err != nil {
		a.logger.Error("could not read audit export rows", "error", err)
		return
	}
	writer.Flush()
	if err = writer.Error(); err != nil {
		a.logger.Error("could not finish audit export", "error", err)
	}
}

func setCSVDownloadHeaders(w http.ResponseWriter, filename string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
}

func (a *app) checkExportSize(w http.ResponseWriter, r *http.Request, query string, args ...any) bool {
	var total int64
	if err := a.db.QueryRow(r.Context(), query, args...).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "could not check export size")
		return false
	}
	if total > maxCSVExportRows {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("export exceeds the %d-row limit; apply filters", maxCSVExportRows))
		return false
	}
	return true
}

func writeSafeCSVRow(writer *csv.Writer, values ...string) error {
	safeValues := make([]string, len(values))
	for i, value := range values {
		safeValues[i] = csvSafeCell(value)
	}
	return writer.Write(safeValues)
}
func csvSafeCell(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}
func validateStudentProfile(username, fullName, group string) error {
	if username == "" || fullName == "" {
		return errors.New("username and full name are required")
	}
	if len(username) > 100 || len(fullName) > 200 || len(group) > 100 {
		return errors.New("username, full name, or group exceeds its maximum length")
	}
	return nil
}
func (a *app) listAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT id::text,admin_user_id::text,action,target_user_id::text,old_values,new_values,created_at FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		writeError(w, 500, "could not load audit logs")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, admin, action string
		var target *string
		var old, new json.RawMessage
		var created time.Time
		if err = rows.Scan(&id, &admin, &action, &target, &old, &new, &created); err != nil {
			writeError(w, 500, "could not load audit logs")
			return
		}
		items = append(items, map[string]any{"id": id, "admin_user_id": admin, "action": action, "target_user_id": target, "old_values": old, "new_values": new, "created_at": created})
	}
	if err = rows.Err(); err != nil {
		writeError(w, 500, "could not load audit logs")
		return
	}
	rows.Close()
	var total int64
	if err = a.db.QueryRow(r.Context(), `SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
		writeError(w, 500, "could not count audit logs")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "limit": limit, "offset": offset, "total": total})
}

func almaty() *time.Location {
	loc, err := time.LoadLocation("Asia/Almaty")
	if err != nil {
		return time.FixedZone("ALMT", 5*60*60)
	}
	return loc
}
func currentUser(r *http.Request) identity {
	u, _ := r.Context().Value(userContextKey).(identity)
	return u
}
func validID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, 400, "invalid ID")
		return uuid.Nil, false
	}
	return id, true
}
func pagination(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	offset := 0
	if rawOffset := r.URL.Query().Get("offset"); rawOffset != "" {
		var err error
		offset, err = strconv.Atoi(rawOffset)
		if err != nil || offset < 0 || offset > maxPaginationOffset {
			writeError(w, http.StatusBadRequest, "offset must be between 0 and 10000")
			return 0, 0, false
		}
	}
	return limit, offset, true
}
func validDateFilter(w http.ResponseWriter, date string) bool {
	if date == "" {
		return true
	}
	if _, err := time.Parse("2006-01-02", date); err != nil {
		writeError(w, http.StatusBadRequest, "date must use YYYY-MM-DD format")
		return false
	}
	return true
}
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, 400, "invalid JSON request")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, 400, "request must contain one JSON value")
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
