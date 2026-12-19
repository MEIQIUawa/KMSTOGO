package kms

import (
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"
)

// parseGUID converts a standard "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" UUID
// string into the on-wire GUID byte order used by KMS (Data1/Data2/Data3
// little-endian, Data4 unchanged).
func parseGUID(s string) GUID {
	var g GUID
	clean := strings.ReplaceAll(s, "-", "")
	clean = strings.ReplaceAll(clean, "{", "")
	clean = strings.ReplaceAll(clean, "}", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return g
	}
	binary.LittleEndian.PutUint32(g[0:4], binary.BigEndian.Uint32(b[0:4]))
	binary.LittleEndian.PutUint16(g[4:6], binary.BigEndian.Uint16(b[4:6]))
	binary.LittleEndian.PutUint16(g[6:8], binary.BigEndian.Uint16(b[6:8]))
	copy(g[8:16], b[8:16])
	return g
}

// supplementarySkuItems extends the embedded product database with the
// remaining Windows Server 2022/2025 Azure Core edition activation IDs
// (from Microsoft's KMS client setup keys / KMS_VL_ALL).
var supplementarySkuItems = []Item{
	{
		GUID:            parseGUID("8c8f0ad3-9a43-4e05-b840-93b8d1475cbc"),
		Name:            "Windows Server 2022 Datacenter: Azure Edition Core",
		AppIndex:        0,
		ProtocolVersion: 6,
		NCountPolicy:    5,
	},
	{
		GUID:            parseGUID("45b5aff2-60a0-42f2-bc4b-ec6e5f7b527e"),
		Name:            "Windows Server 2025 Datacenter: Azure Edition Core",
		AppIndex:        0,
		ProtocolVersion: 6,
		NCountPolicy:    5,
	},
}

// extraHostBuilds supplements the host build table with Windows 10 2004+,
// Windows 11 and Windows Server 2025 builds used for ePID generation.
var extraHostBuilds = []HostBuild{
	{DisplayName: "Windows 11 24H2 / Server 2025", ReleaseDate: 1727740800, BuildNumber: 26100, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 11 23H2", ReleaseDate: 1695772800, BuildNumber: 22631, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 11 22H2", ReleaseDate: 1662768000, BuildNumber: 22621, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 11 21H2", ReleaseDate: 1633046400, BuildNumber: 22000, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 10 22H2", ReleaseDate: 1664582400, BuildNumber: 19045, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 10 21H2", ReleaseDate: 1633046400, BuildNumber: 19044, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 10 2004", ReleaseDate: 1587513600, BuildNumber: 19041, PlatformID: 3612, Flags: 7},
	{DisplayName: "Windows 8.1 / Server 2012 R2", ReleaseDate: 1381968000, BuildNumber: 9600, PlatformID: 6401, Flags: 7},
	{DisplayName: "Windows 8 / Server 2012", ReleaseDate: 1346716800, BuildNumber: 9200, PlatformID: 5426, Flags: 7},
	{DisplayName: "Windows 7 / Server 2008 R2 SP1", ReleaseDate: 1297814400, BuildNumber: 7601, PlatformID: 55041, Flags: 6},
	{DisplayName: "Windows Vista / Server 2008 SP2", ReleaseDate: 1248220800, BuildNumber: 6002, PlatformID: 55041, Flags: 6},
}

// applyModernData normalizes the imported product database so every Windows
// product resolves to its matching ePID group and the host build table covers
// all modern Windows releases.
func (d *Data) applyModernData() {
	// The newer database dropped the China Government ePID group; keep it for
	// China Government / Enterprise G editions.
	if d.csvlkIndex(3858) < 0 {
		d.Csvlk = append(d.Csvlk, CsvlkData{
			EPid:        "03612-03858-053-089516-03-1033-17763.0000-2972018",
			ReleaseDate: 1491350400,
			GroupID:     3858,
			MinKeyID:    15000000,
			MaxKeyID:    999999999,
		})
	}

	winDefault := d.defaultCsvlkIndex()
	gov := d.csvlkIndex(3858)
	srv2025 := d.csvlkIndex(4919)
	if srv2025 < 0 {
		srv2025 = winDefault
	}

	for i := range d.KmsItems {
		it := &d.KmsItems[i]
		if it.AppIndex != 0 {
			continue
		}
		switch {
		case strings.Contains(it.Name, "Server 2025"):
			it.EPidIndex = uint8(srv2025)
		case strings.Contains(it.Name, "Government"), strings.Contains(it.Name, "Enterprise G"):
			it.EPidIndex = uint8(gov)
		default:
			it.EPidIndex = uint8(winDefault)
		}
	}
	for i := range d.SkuItems {
		it := &d.SkuItems[i]
		if it.AppIndex != 0 {
			continue
		}
		if strings.Contains(it.Name, "Government") || strings.Contains(it.Name, "Enterprise G") {
			it.EPidIndex = uint8(gov)
		} else {
			it.EPidIndex = uint8(winDefault)
		}
	}

	seen := make(map[int32]bool, len(d.HostBuilds))
	for _, hb := range d.HostBuilds {
		seen[hb.BuildNumber] = true
	}
	for _, hb := range extraHostBuilds {
		if !seen[hb.BuildNumber] {
			d.HostBuilds = append(d.HostBuilds, hb)
			seen[hb.BuildNumber] = true
		}
	}
	sort.Slice(d.HostBuilds, func(i, j int) bool {
		return d.HostBuilds[i].BuildNumber > d.HostBuilds[j].BuildNumber
	})
}

// csvlkIndex returns the index of the first csvlk entry with the given group ID.
func (d *Data) csvlkIndex(groupID uint32) int {
	for i, c := range d.Csvlk {
		if c.GroupID == groupID {
			return i
		}
	}
	return -1
}

// defaultCsvlkIndex returns the newest Windows (GroupID 206) ePID group.
func (d *Data) defaultCsvlkIndex() int {
	idx := 0
	var newest int64 = -1
	for i, c := range d.Csvlk {
		if c.GroupID == 206 && c.ReleaseDate > newest {
			newest = c.ReleaseDate
			idx = i
		}
	}
	return idx
}
