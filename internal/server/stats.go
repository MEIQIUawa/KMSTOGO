package server

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"kmstogo/internal/kms"
)

// ClientRecord is a per-client summary kept for the management UI.
type ClientRecord struct {
	CMID        string    `json:"cmid"`
	IP          string    `json:"ip"`
	Product     string    `json:"product"`
	Workstation string    `json:"workstation"`
	Count       int       `json:"count"`
	LastSeen    time.Time `json:"last_seen"`
}

// ActivityEntry is a single request event in the recent-activity log.
type ActivityEntry struct {
	Time        time.Time `json:"time"`
	IP          string    `json:"ip"`
	MajorVer    int       `json:"version"`
	Product     string    `json:"product"`
	Workstation string    `json:"workstation"`
	EPid        string    `json:"epid"`
	Rejected    bool      `json:"rejected"`
	Error       uint32    `json:"error,omitempty"`
}

// Stats tracks aggregate counters and recent activity for the web UI.
// Records are persisted to the SQLite database file (kmstogo.db).
type Stats struct {
	mu        sync.Mutex
	StartTime time.Time

	TotalRequests  int
	Rejected       int
	Accepted       int
	ProductCounts  map[string]int
	ClientCounts   map[string]*ClientRecord
	RecentActivity []ActivityEntry

	db        *sql.DB
	storePath string
	logf      *log.Logger
}

const statsSchema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS product_counts (
	name  TEXT PRIMARY KEY,
	count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS clients (
	cmid        TEXT PRIMARY KEY,
	ip          TEXT NOT NULL,
	product     TEXT NOT NULL,
	workstation TEXT NOT NULL,
	count       INTEGER NOT NULL,
	last_seen   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	time        TEXT NOT NULL,
	ip          TEXT NOT NULL,
	version     INTEGER NOT NULL,
	product     TEXT NOT NULL,
	workstation TEXT NOT NULL,
	epid        TEXT NOT NULL,
	rejected    INTEGER NOT NULL,
	error       INTEGER NOT NULL DEFAULT 0
);
`

const maxActivityEntries = 500

// NewStats creates a stats tracker backed by the SQLite database at storePath.
// When storePath is empty it runs in memory only. The database file and its
// tables are created automatically on first open.
func NewStats(storePath string, logger *log.Logger) (*Stats, error) {
	s := &Stats{
		StartTime:     time.Now(),
		ProductCounts: make(map[string]int),
		ClientCounts:  make(map[string]*ClientRecord),
		storePath:     storePath,
		logf:          logger,
	}
	if storePath == "" {
		return s, nil
	}
	db, err := sql.Open("sqlite", storePath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database %s: %w", storePath, err)
	}
	// 单连接串行写入，避免并发写入导致的 SQLITE_BUSY。
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite database %s: %w", storePath, err)
	}
	if _, err := db.Exec(statsSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	_ = os.Chmod(storePath, 0o600)
	s.db = db
	if err := s.load(); err != nil {
		db.Close()
		return nil, fmt.Errorf("load stats from %s: %w", storePath, err)
	}
	return s, nil
}

func (s *Stats) load() error {
	// 计数器
	rows, err := s.db.Query(`SELECT key, value FROM meta`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			rows.Close()
			return err
		}
		n, _ := strconv.Atoi(val)
		switch key {
		case "total_requests":
			s.TotalRequests = n
		case "accepted":
			s.Accepted = n
		case "rejected":
			s.Rejected = n
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// 产品分布
	rows, err = s.db.Query(`SELECT name, count FROM product_counts`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var name string
		var count int
		if err := rows.Scan(&name, &count); err != nil {
			rows.Close()
			return err
		}
		s.ProductCounts[name] = count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// 客户端
	rows, err = s.db.Query(`SELECT cmid, ip, product, workstation, count, last_seen FROM clients`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var rec ClientRecord
		var lastSeen string
		if err := rows.Scan(&rec.CMID, &rec.IP, &rec.Product, &rec.Workstation, &rec.Count, &lastSeen); err != nil {
			rows.Close()
			return err
		}
		rec.LastSeen = parseDBTime(lastSeen)
		s.ClientCounts[rec.CMID] = &rec
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	// 活动日志（仅保留最近 maxActivityEntries 条）
	rows, err = s.db.Query(`
		SELECT time, ip, version, product, workstation, epid, rejected, error
		FROM activity ORDER BY id DESC LIMIT ?`, maxActivityEntries)
	if err != nil {
		return err
	}
	var reversed []ActivityEntry
	for rows.Next() {
		var entry ActivityEntry
		var ts string
		var rejected int
		var errCode uint32
		if err := rows.Scan(&ts, &entry.IP, &entry.MajorVer, &entry.Product, &entry.Workstation, &entry.EPid, &rejected, &errCode); err != nil {
			rows.Close()
			return err
		}
		entry.Time = parseDBTime(ts)
		entry.Rejected = rejected != 0
		entry.Error = errCode
		reversed = append(reversed, entry)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for i := len(reversed) - 1; i >= 0; i-- {
		s.RecentActivity = append(s.RecentActivity, reversed[i])
	}
	return nil
}

func parseDBTime(v string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

func formatDBTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func (s *Stats) logError(format string, args ...interface{}) {
	if s.logf != nil {
		s.logf.Printf(format, args...)
	}
}

// persistRecordLocked writes a single request event to SQLite.
// The caller must hold s.mu.
func (s *Stats) persistRecordLocked(product, clientKey string, entry ActivityEntry) {
	if s.db == nil {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		s.logError("stats db begin failed: %v", err)
		return
	}
	defer tx.Rollback()

	meta := []struct {
		key string
		val int
	}{
		{"total_requests", s.TotalRequests},
		{"accepted", s.Accepted},
		{"rejected", s.Rejected},
	}
	for _, m := range meta {
		if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, m.key, strconv.Itoa(m.val)); err != nil {
			s.logError("stats db write meta failed: %v", err)
			return
		}
	}
	if _, err := tx.Exec(`INSERT INTO product_counts(name, count) VALUES(?, 1)
		ON CONFLICT(name) DO UPDATE SET count = count + 1`, product); err != nil {
		s.logError("stats db write product failed: %v", err)
		return
	}
	if rec := s.ClientCounts[clientKey]; rec != nil {
		if _, err := tx.Exec(`INSERT INTO clients(cmid, ip, product, workstation, count, last_seen)
			VALUES(?, ?, ?, ?, ?, ?)
			ON CONFLICT(cmid) DO UPDATE SET
				ip = excluded.ip,
				product = excluded.product,
				workstation = excluded.workstation,
				count = excluded.count,
				last_seen = excluded.last_seen`,
			rec.CMID, rec.IP, rec.Product, rec.Workstation, rec.Count, formatDBTime(rec.LastSeen)); err != nil {
			s.logError("stats db write client failed: %v", err)
			return
		}
	}
	rejected := 0
	if entry.Rejected {
		rejected = 1
	}
	if _, err := tx.Exec(`INSERT INTO activity(time, ip, version, product, workstation, epid, rejected, error)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		formatDBTime(entry.Time), entry.IP, entry.MajorVer, entry.Product, entry.Workstation, entry.EPid, rejected, entry.Error); err != nil {
		s.logError("stats db write activity failed: %v", err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM activity WHERE id IN (
		SELECT id FROM activity ORDER BY id DESC LIMIT -1 OFFSET ?)`, maxActivityEntries); err != nil {
		s.logError("stats db trim activity failed: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.logError("stats db commit failed: %v", err)
	}
}

// Clear resets all counters, clients and activity records in memory and in the
// database. The process start time (uptime) is kept unchanged.
func (s *Stats) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.TotalRequests = 0
	s.Accepted = 0
	s.Rejected = 0
	s.ProductCounts = make(map[string]int)
	s.ClientCounts = make(map[string]*ClientRecord)
	s.RecentActivity = nil

	if s.db == nil {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		s.logError("stats db begin clear failed: %v", err)
		return
	}
	defer tx.Rollback()
	for _, table := range []string{"meta", "product_counts", "clients", "activity"} {
		if _, err := tx.Exec(`DELETE FROM ` + table); err != nil {
			s.logError("stats db clear %s failed: %v", table, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.logError("stats db clear commit failed: %v", err)
	}
}

// Record ingests a request event and persists it to SQLite.
func (s *Stats) Record(ev kms.RequestEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.TotalRequests++
	if ev.Rejected {
		s.Rejected++
	} else {
		s.Accepted++
	}

	product := ev.ProductName
	if product == "" {
		product = ev.KMSID.String()
	}
	s.ProductCounts[product]++

	key := ev.CMID.String()
	if rec, ok := s.ClientCounts[key]; ok {
		rec.Count++
		rec.LastSeen = ev.Time
		rec.IP = ev.IP
		rec.Product = product
		rec.Workstation = ev.Workstation
	} else {
		s.ClientCounts[key] = &ClientRecord{
			CMID:        key,
			IP:          ev.IP,
			Product:     product,
			Workstation: ev.Workstation,
			Count:       1,
			LastSeen:    ev.Time,
		}
	}

	entry := ActivityEntry{
		Time:        ev.Time,
		IP:          ev.IP,
		MajorVer:    int(ev.MajorVer),
		Product:     product,
		Workstation: ev.Workstation,
		EPid:        ev.EPid,
		Rejected:    ev.Rejected,
		Error:       ev.Error,
	}
	s.RecentActivity = append(s.RecentActivity, entry)
	if len(s.RecentActivity) > maxActivityEntries {
		s.RecentActivity = s.RecentActivity[len(s.RecentActivity)-maxActivityEntries:]
	}
	s.persistRecordLocked(product, key, entry)
}

// Snapshot returns a JSON-friendly view of the current statistics.
func (s *Stats) Snapshot() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()

	products := make([]map[string]interface{}, 0, len(s.ProductCounts))
	for name, count := range s.ProductCounts {
		products = append(products, map[string]interface{}{"name": name, "count": count})
	}
	sort.Slice(products, func(i, j int) bool {
		return products[i]["count"].(int) > products[j]["count"].(int)
	})

	clients := make([]ClientRecord, 0, len(s.ClientCounts))
	for _, c := range s.ClientCounts {
		clients = append(clients, *c)
	}
	sort.Slice(clients, func(i, j int) bool {
		return clients[i].LastSeen.After(clients[j].LastSeen)
	})

	activity := make([]ActivityEntry, len(s.RecentActivity))
	copy(activity, s.RecentActivity)

	return map[string]interface{}{
		"uptime_seconds": int64(time.Since(s.StartTime).Seconds()),
		"start_time":     s.StartTime,
		"total_requests": s.TotalRequests,
		"accepted":       s.Accepted,
		"rejected":       s.Rejected,
		"products":       products,
		"clients":        clients,
		"activity":       activity,
	}
}
