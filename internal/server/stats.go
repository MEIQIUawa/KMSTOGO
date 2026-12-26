package server

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"sort"
	"sync"
	"time"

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
type Stats struct {
	mu        sync.Mutex
	StartTime time.Time

	TotalRequests  int
	Rejected       int
	Accepted       int
	ProductCounts  map[string]int
	ClientCounts   map[string]*ClientRecord
	RecentActivity []ActivityEntry

	storePath string
	logf      *log.Logger
}

// statsFile is the persisted representation of Stats.
type statsFile struct {
	TotalRequests  int                      `json:"total_requests"`
	Accepted       int                      `json:"accepted"`
	Rejected       int                      `json:"rejected"`
	ProductCounts  map[string]int           `json:"product_counts"`
	ClientCounts   map[string]*ClientRecord `json:"client_counts"`
	RecentActivity []ActivityEntry          `json:"recent_activity"`
}

// NewStats creates a stats tracker and loads persisted records from storePath
// when it is non-empty. A missing store file starts with empty statistics.
func NewStats(storePath string, logger *log.Logger) *Stats {
	s := &Stats{
		StartTime:     time.Now(),
		ProductCounts: make(map[string]int),
		ClientCounts:  make(map[string]*ClientRecord),
		storePath:     storePath,
		logf:          logger,
	}
	if storePath != "" {
		s.load()
	}
	return s
}

func (s *Stats) load() {
	data, err := os.ReadFile(s.storePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && s.logf != nil {
			s.logf.Printf("failed to read stats store %s: %v", s.storePath, err)
		}
		return
	}
	var f statsFile
	if err := json.Unmarshal(data, &f); err != nil {
		if s.logf != nil {
			s.logf.Printf("failed to parse stats store %s: %v", s.storePath, err)
		}
		return
	}
	s.TotalRequests = f.TotalRequests
	s.Accepted = f.Accepted
	s.Rejected = f.Rejected
	if f.ProductCounts != nil {
		s.ProductCounts = f.ProductCounts
	}
	if f.ClientCounts != nil {
		for key, rec := range f.ClientCounts {
			if rec == nil {
				delete(f.ClientCounts, key)
				continue
			}
			s.ClientCounts[key] = rec
		}
	}
	if f.RecentActivity != nil {
		s.RecentActivity = f.RecentActivity
		if len(s.RecentActivity) > maxActivityEntries {
			s.RecentActivity = s.RecentActivity[len(s.RecentActivity)-maxActivityEntries:]
		}
	}
}

// persistLocked writes the current statistics to the configured store file.
// The caller must hold s.mu.
func (s *Stats) persistLocked() {
	if s.storePath == "" {
		return
	}
	data, err := json.MarshalIndent(statsFile{
		TotalRequests:  s.TotalRequests,
		Accepted:       s.Accepted,
		Rejected:       s.Rejected,
		ProductCounts:  s.ProductCounts,
		ClientCounts:   s.ClientCounts,
		RecentActivity: s.RecentActivity,
	}, "", "  ")
	if err != nil {
		if s.logf != nil {
			s.logf.Printf("failed to encode stats store: %v", err)
		}
		return
	}
	tmp := s.storePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		if s.logf != nil {
			s.logf.Printf("failed to write stats store %s: %v", s.storePath, err)
		}
		return
	}
	if err := os.Rename(tmp, s.storePath); err != nil {
		if s.logf != nil {
			s.logf.Printf("failed to replace stats store %s: %v", s.storePath, err)
		}
	}
}

// Clear resets all counters, clients and activity records and persists the
// empty state. The process start time (uptime) is kept unchanged.
func (s *Stats) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.TotalRequests = 0
	s.Accepted = 0
	s.Rejected = 0
	s.ProductCounts = make(map[string]int)
	s.ClientCounts = make(map[string]*ClientRecord)
	s.RecentActivity = nil
	s.persistLocked()
}

const maxActivityEntries = 500

// Record ingests a request event.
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

	s.RecentActivity = append(s.RecentActivity, ActivityEntry{
		Time:        ev.Time,
		IP:          ev.IP,
		MajorVer:    int(ev.MajorVer),
		Product:     product,
		Workstation: ev.Workstation,
		EPid:        ev.EPid,
		Rejected:    ev.Rejected,
		Error:       ev.Error,
	})
	if len(s.RecentActivity) > maxActivityEntries {
		s.RecentActivity = s.RecentActivity[len(s.RecentActivity)-maxActivityEntries:]
	}
	s.persistLocked()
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
