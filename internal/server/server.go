package server

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"

	"kmstogo/internal/kms"
	"kmstogo/internal/rpc"
)

//go:embed web/*
var webFS embed.FS

// App wires together the KMS server, the web management UI and shared stats.
type App struct {
	data       *kms.Data
	stats      *Stats
	configPath string
	webDir     string
	logf       *log.Logger
	auth       *AuthManager

	cfg    atomic.Pointer[Config]
	kmsSrv atomic.Pointer[kms.Server]
}

// New creates an App from parsed KMS data and configuration. When webDir is
// non-empty, web assets are served from that directory (for development)
// instead of the embedded copies. The operator account is stored next to the
// configuration file as kmsd-auth.json.
func New(data *kms.Data, cfg Config, configPath, webDir string, logger *log.Logger) (*App, error) {
	authPath := "kmsd-auth.json"
	statsPath := "kmstogo.db"
	if configPath != "" {
		dir := filepath.Dir(configPath)
		authPath = filepath.Join(dir, "kmsd-auth.json")
		statsPath = filepath.Join(dir, "kmstogo.db")
	}
	auth, err := NewAuthManager(authPath, logger)
	if err != nil {
		return nil, fmt.Errorf("init auth: %w", err)
	}
	stats, err := NewStats(statsPath, logger)
	if err != nil {
		return nil, fmt.Errorf("init stats: %w", err)
	}
	a := &App{data: data, stats: stats, configPath: configPath, webDir: webDir, logf: logger, auth: auth}
	a.Reload(cfg)
	return a, nil
}

// Reload rebuilds the KMS server from a new configuration.
func (a *App) Reload(cfg Config) {
	cfg.sanitize()
	srv := kms.NewServer(a.data, cfg.kmsOptions())
	srv.Logf = a.logf.Printf
	srv.OnRequest = a.stats.Record
	a.kmsSrv.Store(srv)
	a.cfg.Store(&cfg)
}

// HandleKMS processes one KMS request from a connected RPC client.
func (a *App) HandleKMS(req []byte, ip string) ([]byte, uint32) {
	return a.kmsSrv.Load().Handle(req, ip)
}

// Config returns the current configuration.
func (a *App) Config() Config {
	return *a.cfg.Load()
}

// Run starts the KMS listener and the web UI and blocks until one exits.
func (a *App) Run() error {
	errCh := make(chan error, 2)

	go func() { errCh <- a.serveKMS() }()
	go func() { errCh <- a.serveHTTP() }()

	return <-errCh
}

func (a *App) serveKMS() error {
	cfg := a.Config()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	a.logf.Printf("KMS server listening on %s", cfg.Listen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			ip := remoteIP(c)
			a.logf.Printf("RPC connection accepted: %s", ip)
			rpc.Serve(c, ip, a.HandleKMS)
		}(conn)
	}
}

func (a *App) serveHTTP() error {
	cfg := a.Config()
	mux := http.NewServeMux()

	// Public endpoints: operator login/auth flow and the activation key list.
	mux.HandleFunc("/api/auth/challenge", a.handleAuthChallenge)
	mux.HandleFunc("/api/auth/login", a.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", a.handleAuthLogout)
	mux.HandleFunc("/api/auth/me", a.handleAuthMe)
	mux.HandleFunc("/api/auth/password", a.handleAuthPassword)
	mux.HandleFunc("/api/auth/force-change", a.handleAuthForceChange)
	mux.HandleFunc("/api/auth/totp/setup", a.handleTOTPSetup)
	mux.HandleFunc("/api/auth/totp/enable", a.handleTOTPEnable)
	mux.HandleFunc("/api/auth/totp/disable", a.handleTOTPDisable)
	mux.HandleFunc("/api/keys", a.handleKeys)

	// Management endpoints require an authenticated operator session.
	mux.HandleFunc("/api/status", a.withAuth(a.handleStatus))
	mux.HandleFunc("/api/stats", a.withAuth(a.handleStats))
	mux.HandleFunc("/api/config", a.withAuth(a.handleConfig))
	mux.HandleFunc("/api/products", a.withAuth(a.handleProducts))
	mux.HandleFunc("/", a.handleUI)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	})

	a.logf.Printf("Web management UI listening on http://%s", cfg.WebListen)
	return http.ListenAndServe(cfg.WebListen, handler)
}

// withAuth guards management APIs with the operator session, CSRF token and
// the forced password change policy.
func (a *App) withAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := a.auth.sessionFromRequest(r)
		if sess == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !csrfOK(r, sess) {
			writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
			return
		}
		if a.auth.mustChangePassword() {
			writeError(w, http.StatusForbidden, "password_change_required", "请先修改初始密码")
			return
		}
		h(w, r)
	}
}

func remoteIP(c net.Conn) string {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

func (a *App) handleUI(w http.ResponseWriter, r *http.Request) {
	// /admin 是独立的后台管理页面入口。
	if r.URL.Path == "/admin" || r.URL.Path == "/admin/" {
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/admin.html"
		r = r2
	}
	if a.webDir != "" {
		http.FileServer(http.Dir(a.webDir)).ServeHTTP(w, r)
		return
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		http.Error(w, "embedded web assets unavailable", http.StatusInternalServerError)
		return
	}
	http.FileServer(http.FS(sub)).ServeHTTP(w, r)
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 请求")
		return
	}
	writeJSON(w, map[string]interface{}{
		"config": a.Config(),
		"stats":  a.stats.Snapshot(),
	})
}

func (a *App) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 DELETE 请求")
		return
	}
	a.stats.Clear()
	if a.logf != nil {
		a.logf.Printf("cleared all statistics and activity records")
	}
	writeJSON(w, map[string]interface{}{"ok": true, "stats": a.stats.Snapshot()})
}

func (a *App) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, a.Config())
	case http.MethodPut:
		var cfg Config
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON: "+err.Error())
			return
		}
		cfg.sanitize()
		a.Reload(cfg)
		if a.configPath != "" {
			if err := cfg.Save(a.configPath); err != nil {
				writeError(w, http.StatusInternalServerError, "save_failed", "saved to memory but failed to persist: "+err.Error())
				return
			}
		}
		writeJSON(w, cfg)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

// productView is a JSON-friendly product entry.
type productView struct {
	GUID            string `json:"guid"`
	Name            string `json:"name"`
	AppIndex        int    `json:"app_index"`
	EPidIndex       int    `json:"epid_index"`
	NCountPolicy    int    `json:"n_count_policy"`
	ProtocolVersion int    `json:"protocol_version"`
}

func (a *App) handleProducts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	app := a.data.AppItems
	kmsItems := a.data.KmsItems
	sku := a.data.SkuItems

	result := map[string]interface{}{
		"apps":  toProductViews(app),
		"kms":   toProductViews(kmsItems),
		"sku":   toProductViews(sku),
		"hosts": hostViews(a.data.HostBuilds),
		"csvlk": csvlkViews(a.data.Csvlk),
	}
	writeJSON(w, result)
}

func toProductViews(items []kms.Item) []productView {
	out := make([]productView, 0, len(items))
	for _, it := range items {
		out = append(out, productView{
			GUID:            it.GUID.String(),
			Name:            it.Name,
			AppIndex:        int(it.AppIndex),
			EPidIndex:       int(it.EPidIndex),
			NCountPolicy:    int(it.NCountPolicy),
			ProtocolVersion: int(it.ProtocolVersion),
		})
	}
	return out
}

func hostViews(hosts []kms.HostBuild) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, map[string]interface{}{
			"name":        h.DisplayName,
			"build":       h.BuildNumber,
			"platform_id": h.PlatformID,
			"release":     h.ReleaseDate,
		})
	}
	return out
}

func csvlkViews(c []kms.CsvlkData) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(c))
	for _, e := range c {
		out = append(out, map[string]interface{}{
			"epid":               e.EPid,
			"group_id":           e.GroupID,
			"min_key_id":         e.MinKeyID,
			"max_key_id":         e.MaxKeyID,
			"min_active_clients": e.MinActiveClients,
		})
	}
	return out
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONStatus(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSONStatus(w, status, map[string]string{"error": msg, "code": code})
}
