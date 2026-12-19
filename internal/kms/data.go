package kms

import (
	"encoding/binary"
	"errors"
)

// CsvlkData describes one client-specific volume license key group.
type CsvlkData struct {
	EPid             string
	ReleaseDate      int64
	GroupID          uint32
	MinKeyID         uint32
	MaxKeyID         uint32
	MinActiveClients uint8
}

// HostBuild describes a Windows build used for ePID generation.
type HostBuild struct {
	DisplayName string
	ReleaseDate int64
	BuildNumber int32
	PlatformID  int32
	Flags       uint32
}

// Item is a single product entry (application, KMS or SKU).
type Item struct {
	GUID            GUID
	Name            string
	AppIndex        uint8
	KmsIndex        uint8
	ProtocolVersion uint8
	NCountPolicy    uint8
	IsRetail        uint8
	IsPreview       uint8
	EPidIndex       uint8
}

// Data is the fully-parsed KMS product database.
type Data struct {
	AppItems   []Item
	KmsItems   []Item
	SkuItems   []Item
	HostBuilds []HostBuild
	Csvlk      []CsvlkData
}

// DefaultData returns the embedded vlmcsd KMS product database blob.
func DefaultData() []byte {
	return defaultKmsData
}

// LoadData parses a raw vlmcsd KMS data blob (format version 2.x).
func LoadData(blob []byte) (*Data, error) {
	if len(blob) < 72 {
		return nil, errors.New("kms: data blob too small")
	}
	if string(blob[0:4]) != "KMD\x00" {
		return nil, errors.New("kms: bad data magic")
	}
	minorVer := binary.LittleEndian.Uint16(blob[4:])
	majorVer := binary.LittleEndian.Uint16(blob[6:])
	if majorVer != 2 || minorVer != 0 {
		return nil, errors.New("kms: unsupported data version")
	}

	csvlkCount := int(blob[8])
	appCount := int(int32(binary.LittleEndian.Uint32(blob[12:])))
	kmsCount := int(int32(binary.LittleEndian.Uint32(blob[16:])))
	skuCount := int(int32(binary.LittleEndian.Uint32(blob[20:])))
	hostCount := int(int32(binary.LittleEndian.Uint32(blob[24:])))

	appOffset := binary.LittleEndian.Uint64(blob[32:])
	kmsOffset := binary.LittleEndian.Uint64(blob[40:])
	skuOffset := binary.LittleEndian.Uint64(blob[48:])
	hostOffset := binary.LittleEndian.Uint64(blob[56:])

	d := &Data{}
	d.Csvlk = make([]CsvlkData, csvlkCount)
	for i := 0; i < csvlkCount; i++ {
		off := 72 + i*32
		if off+32 > len(blob) {
			return nil, errors.New("kms: truncated csvlk data")
		}
		ep := binary.LittleEndian.Uint64(blob[off:])
		d.Csvlk[i] = CsvlkData{
			EPid:             cString(blob, int(ep)),
			ReleaseDate:      int64(binary.LittleEndian.Uint64(blob[off+8:])),
			GroupID:          binary.LittleEndian.Uint32(blob[off+16:]),
			MinKeyID:         binary.LittleEndian.Uint32(blob[off+20:]),
			MaxKeyID:         binary.LittleEndian.Uint32(blob[off+24:]),
			MinActiveClients: blob[off+28],
		}
	}

	var err error
	if d.AppItems, err = parseItems(blob, int(appOffset), appCount); err != nil {
		return nil, err
	}
	if d.KmsItems, err = parseItems(blob, int(kmsOffset), kmsCount); err != nil {
		return nil, err
	}
	if d.SkuItems, err = parseItems(blob, int(skuOffset), skuCount); err != nil {
		return nil, err
	}
	if d.HostBuilds, err = parseHostBuilds(blob, int(hostOffset), hostCount); err != nil {
		return nil, err
	}
	d.SkuItems = append(d.SkuItems, supplementarySkuItems...)
	d.applyModernData()
	return d, nil
}

func parseItems(blob []byte, off, count int) ([]Item, error) {
	items := make([]Item, count)
	for i := 0; i < count; i++ {
		p := off + i*32
		if p+32 > len(blob) {
			return nil, errors.New("kms: truncated item data")
		}
		var g GUID
		copy(g[:], blob[p:p+16])
		items[i] = Item{
			GUID:            g,
			Name:            cString(blob, int(binary.LittleEndian.Uint64(blob[p+16:]))),
			AppIndex:        blob[p+24],
			KmsIndex:        blob[p+25],
			ProtocolVersion: blob[p+26],
			NCountPolicy:    blob[p+27],
			IsRetail:        blob[p+28],
			IsPreview:       blob[p+29],
			EPidIndex:       blob[p+30],
		}
	}
	return items, nil
}

func parseHostBuilds(blob []byte, off, count int) ([]HostBuild, error) {
	builds := make([]HostBuild, count)
	for i := 0; i < count; i++ {
		p := off + i*32
		if p+32 > len(blob) {
			return nil, errors.New("kms: truncated host build data")
		}
		builds[i] = HostBuild{
			DisplayName: cString(blob, int(binary.LittleEndian.Uint64(blob[p:]))),
			ReleaseDate: int64(binary.LittleEndian.Uint64(blob[p+8:])),
			BuildNumber: int32(binary.LittleEndian.Uint32(blob[p+16:])),
			PlatformID:  int32(binary.LittleEndian.Uint32(blob[p+20:])),
			Flags:       binary.LittleEndian.Uint32(blob[p+24:]),
		}
	}
	return builds, nil
}

func cString(blob []byte, off int) string {
	if off < 0 || off >= len(blob) {
		return ""
	}
	end := off
	for end < len(blob) && blob[end] != 0 {
		end++
	}
	return string(blob[off:end])
}

// productIndex finds guid in list, iterating from the end like vlmcsd.
// It returns the index or -1.
func productIndex(guid GUID, list []Item) int {
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].GUID.equal(guid) {
			return i
		}
	}
	return -1
}

// platformID returns the platform id for the newest build <= hostBuild.
func (d *Data) platformID(hostBuild int32) int32 {
	for _, hb := range d.HostBuilds {
		if hb.BuildNumber <= hostBuild {
			return hb.PlatformID
		}
	}
	if len(d.HostBuilds) == 0 {
		return 0
	}
	return d.HostBuilds[len(d.HostBuilds)-1].PlatformID
}

// releaseDate returns the release date for the oldest build >= hostBuild.
func (d *Data) releaseDate(hostBuild int32) int64 {
	for i := len(d.HostBuilds) - 1; i >= 0; i-- {
		if d.HostBuilds[i].BuildNumber >= hostBuild {
			return d.HostBuilds[i].ReleaseDate
		}
	}
	if len(d.HostBuilds) == 0 {
		return 0
	}
	return d.HostBuilds[0].ReleaseDate
}
