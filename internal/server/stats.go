package server

import (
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
}

// NewStats creates an empty stats tracker.
func NewStats() *Stats {
	return &Stats{
		StartTime:     time.Now(),
		ProductCounts: make(map[string]int),
		ClientCounts:  make(map[string]*ClientRecord),
	}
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
