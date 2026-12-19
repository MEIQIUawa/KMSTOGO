package server

import (
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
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

	cfg    atomic.Pointer[Config]
	kmsSrv atomic.Pointer[kms.Server]
}

// New creates an App from parsed KMS data and configuration. When webDir is
// non-empty, web assets are served from that directory (for development)
// instead of the embedded copies.
func New(data *kms.Data, cfg Config, configPath, webDir string, logger *log.Logger) *App {
	a := &App{data: data, stats: NewStats(), configPath: configPath, webDir: webDir, logf: logger}
	a.Reload(cfg)
	return a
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
	mux.HandleFunc("/api/status", a.handleStatus)
	mux.HandleFunc("/api/config", a.handleConfig)
	mux.HandleFunc("/api/products", a.handleProducts)
	mux.HandleFunc("/", a.handleUI)

	a.logf.Printf("Web management UI listening on http://%s", cfg.WebListen)
	return http.ListenAndServe(cfg.WebListen, mux)
}

func remoteIP(c net.Conn) string {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

func (a *App) handleUI(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]interface{}{
		"config": a.Config(),
		"stats":  a.stats.Snapshot(),
	})
}

func (a *App) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, a.Config())
	case http.MethodPut:
		var cfg Config
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		cfg.sanitize()
		a.Reload(cfg)
		if a.configPath != "" {
			if err := cfg.Save(a.configPath); err != nil {
				http.Error(w, "saved to memory but failed to persist: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, cfg)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
