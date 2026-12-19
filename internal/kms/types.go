package kms

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Protocol and structure constants (mirroring vlmcsd's kms.h).
const (
	PIDBufferSize     = 64
	MaxResponseSize   = 384
	MaxClients        = 671
	RequestV4Size     = 252 // sizeof(REQUEST_V4)
	RequestV6Size     = 260 // sizeof(REQUEST_V6)
	RequestStructSize = 236 // sizeof(REQUEST)
)

// AES keys from vlmcsd's crypto.c.
var (
	aesKeyV4 = []byte{0x05, 0x3D, 0x83, 0x07, 0xF9, 0xE5, 0xF0, 0x88, 0xEB, 0x5E, 0xA6, 0x68, 0x6C, 0xF0, 0x37, 0xC7, 0xE4, 0xEF, 0xD2, 0xD6}
	aesKeyV5 = []byte{0xCD, 0x7E, 0x79, 0x6F, 0x2A, 0xB2, 0x5D, 0xCB, 0x55, 0xFF, 0xC8, 0xEF, 0x83, 0x64, 0xC4, 0x70}
	aesKeyV6 = []byte{0xA9, 0x4A, 0x41, 0x95, 0xE2, 0x01, 0x43, 0x2D, 0x9B, 0xCB, 0x46, 0x04, 0x05, 0xD8, 0x4A, 0x21}
)

// Time-slot constants for the KMS v6 HMAC.
const (
	timeC1 uint64 = 0x00000022816889BD
	timeC2 uint64 = 0x000000208CBAB5ED
	timeC3 uint64 = 0x3156CD5AC628477A
)

// DefaultHwID is the default HwId emitted in KMS v6 responses.
var DefaultHwID = [8]byte{0x3A, 0x1C, 0x04, 0x96, 0x00, 0xB6, 0x00, 0x76}

// HRESULT-style status codes returned when a request is rejected.
// A value >= 0x80000000 indicates an error (FAILED() semantics).
const (
	sOK          uint32 = 0
	eInvalidArg  uint32 = 0x8007000D // E_INVALIDARG
	eInvalidData uint32 = 0xC004F06C // client time too far off
	eRetailBeta  uint32 = 0xC004F042 // retail/beta or unknown product
	eTooMany     uint32 = 0xC004D104 // too many clients
)

// GUID is a 16-byte Microsoft GUID in wire (little-endian field) order.
type GUID [16]byte

func (g GUID) String() string {
	data4 := fmt.Sprintf("%02x%02x%02x%02x%02x%02x%02x%02x",
		g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
	return fmt.Sprintf("%08x-%04x-%04x-%s-%s",
		binary.LittleEndian.Uint32(g[0:4]),
		binary.LittleEndian.Uint16(g[4:6]),
		binary.LittleEndian.Uint16(g[6:8]),
		data4[:4], data4[4:])
}

func (g GUID) equal(o GUID) bool { return g == o }

func isZero(g GUID) bool { return g == (GUID{}) }

// Request is the decrypted KMS request base.
type Request struct {
	Version           uint32
	VMInfo            uint32
	LicenseStatus     uint32
	BindingExpiration uint32
	AppID             GUID
	ActID             GUID
	KMSID             GUID
	CMID              GUID
	NPolicy           uint32
	ClientTime        uint64 // FILETIME
	CMIDPrev          GUID
	WorkstationName   [64]uint16
}

func (r *Request) majorVer() uint16 { return uint16(r.Version >> 16) }
func (r *Request) minorVer() uint16 { return uint16(r.Version & 0xffff) }

func parseRequest(b []byte) (*Request, error) {
	if len(b) < RequestStructSize {
		return nil, errors.New("kms: request too small")
	}
	r := &Request{}
	r.Version = binary.LittleEndian.Uint32(b[0:])
	r.VMInfo = binary.LittleEndian.Uint32(b[4:])
	r.LicenseStatus = binary.LittleEndian.Uint32(b[8:])
	r.BindingExpiration = binary.LittleEndian.Uint32(b[12:])
	copy(r.AppID[:], b[16:32])
	copy(r.ActID[:], b[32:48])
	copy(r.KMSID[:], b[48:64])
	copy(r.CMID[:], b[64:80])
	r.NPolicy = binary.LittleEndian.Uint32(b[80:])
	r.ClientTime = binary.LittleEndian.Uint64(b[84:])
	copy(r.CMIDPrev[:], b[92:108])
	for i := 0; i < 64; i++ {
		r.WorkstationName[i] = binary.LittleEndian.Uint16(b[108+2*i:])
	}
	return r, nil
}

// Workstation returns the decoded workstation name (UCS-2 LE to UTF-8).
func (r *Request) Workstation() string {
	var out []rune
	for _, u := range r.WorkstationName {
		if u == 0 {
			break
		}
		out = append(out, rune(u))
	}
	return string(out)
}

// fileTimeNow returns the current time as a Windows FILETIME (100ns since 1601).
func fileTimeNow() uint64 {
	return (uint64(time.Now().Unix()) + 11644473600) * 10000000
}

func fileTimeToUnix(ft uint64) int64 {
	return int64(ft/10000000) - 11644473600
}
