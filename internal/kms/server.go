package kms

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"time"
	"unicode/utf16"

	"kmstogo/internal/rijndael"
)

// Options configures a KMS Server.
type Options struct {
	RandomizationLevel   int
	LCID                 uint16
	HostBuild            uint16
	WhitelistingLevel    uint32
	CheckClientTime      bool
	VLActivationInterval uint32
	VLRenewalInterval    uint32
	HWID                 [8]byte
}

// RequestEvent describes a processed request, for logging and statistics.
type RequestEvent struct {
	Time        time.Time
	IP          string
	MajorVer    uint16
	ProductName string
	Workstation string
	CMID        GUID
	ActID       GUID
	KMSID       GUID
	AppID       GUID
	EPid        string
	Count       uint32
	Rejected    bool
	Error       uint32
}

// Server implements the KMS protocol over a single request.
type Server struct {
	Data      *Data
	Opts      Options
	epids     []string // pre-generated ePIDs per csvlk index (randomization level 1)
	all       []Item   // app + kms + sku items, contiguous as in the data blob
	Logf      func(format string, args ...interface{})
	OnRequest func(ev RequestEvent)
}

// NewServer creates a KMS server and pre-generates ePIDs when configured.
func NewServer(data *Data, opts Options) *Server {
	s := &Server{Data: data, Opts: opts}
	s.Init()
	return s
}

// Init pre-generates ePIDs for randomization level 1.
func (s *Server) Init() {
	s.epids = make([]string, len(s.Data.Csvlk))
	if s.Opts.RandomizationLevel == 1 {
		for i := range s.Data.Csvlk {
			s.epids[i] = s.Data.generateRandomPid(i, s.Opts.LCID, int32(s.Opts.HostBuild))
		}
	}
	s.all = make([]Item, 0, len(s.Data.AppItems)+len(s.Data.KmsItems)+len(s.Data.SkuItems))
	s.all = append(s.all, s.Data.AppItems...)
	s.all = append(s.all, s.Data.KmsItems...)
	s.all = append(s.all, s.Data.SkuItems...)
}

// Handle processes a raw KMS request and returns the raw response. A non-zero
// returned HRESULT indicates the request was rejected.
func (s *Server) Handle(req []byte, ip string) ([]byte, uint32) {
	if len(req) < 4 {
		return nil, eInvalidArg
	}
	version := binary.LittleEndian.Uint32(req[0:4])
	major := uint16(version >> 16)

	var resp []byte
	var hres uint32
	switch major {
	case 4:
		resp, hres = s.createResponseV4(req, ip)
	case 5, 6:
		resp, hres = s.createResponseV6(req, ip)
	default:
		hres = eInvalidArg
	}
	return resp, hres
}

// resolveProductName finds a friendly product name like vlmcsd's logRequest.
func (s *Server) resolveProductName(req *Request) string {
	if i := productIndex(req.ActID, s.all); i >= 0 {
		return s.all[i].Name
	}
	if i := productIndex(req.KMSID, s.all); i >= 0 {
		return s.all[i].Name
	}
	if i := productIndex(req.AppID, s.all); i >= 0 {
		return s.all[i].Name
	}
	return req.ActID.String()
}

func (s *Server) emitEvent(ev *RequestEvent) {
	if s.OnRequest != nil {
		s.OnRequest(*ev)
	}
}

// createResponseBase builds the unencrypted base response.
func (s *Server) createResponseBase(req *Request, ip string) (*baseResponse, uint32) {
	resp := &baseResponse{}

	minClients := req.NPolicy
	requiredClients := minClients
	if requiredClients < 1 {
		requiredClients = 1
	} else {
		requiredClients <<= 1
	}

	index := productIndex(req.KMSID, s.Data.KmsItems)
	ePidIndex := s.Data.defaultCsvlkIndex()
	ePid := s.Data.Csvlk[ePidIndex].EPid
	if index >= 0 {
		idx := int(s.Data.KmsItems[index].EPidIndex)
		if idx >= 0 && idx < len(s.Data.Csvlk) {
			ePidIndex = idx
			ePid = s.Data.Csvlk[ePidIndex].EPid
		}
	}

	ev := &RequestEvent{
		Time:        time.Now(),
		IP:          ip,
		MajorVer:    req.majorVer(),
		ProductName: s.resolveProductName(req),
		Workstation: req.Workstation(),
		CMID:        req.CMID,
		ActID:       req.ActID,
		KMSID:       req.KMSID,
		AppID:       req.AppID,
	}

	if requiredClients > 2000 {
		s.logf("Rejecting request with more than 1000 minimum clients (0x8007000D)")
		ev.Rejected, ev.Error = true, eInvalidArg
		s.emitEvent(ev)
		return nil, eInvalidArg
	}

	if s.Opts.CheckClientTime {
		requestTime := fileTimeToUnix(req.ClientTime)
		diff := requestTime - time.Now().Unix()
		if diff < 0 {
			diff = -diff
		}
		if diff > 60*60*4 {
			s.logf("Client time differs more than 4 hours from system time (0xC004F06C)")
			ev.Rejected, ev.Error = true, eInvalidData
			s.emitEvent(ev)
			return nil, eInvalidData
		}
	}

	if s.Opts.WhitelistingLevel&2 != 0 {
		if index >= 0 && (s.Data.KmsItems[index].IsRetail != 0 || s.Data.KmsItems[index].IsPreview != 0) {
			s.logf("Refusing retail or beta product (0xC004F042)")
			ev.Rejected, ev.Error = true, eRetailBeta
			s.emitEvent(ev)
			return nil, eRetailBeta
		}
	}

	if s.Opts.WhitelistingLevel&1 != 0 && index < 0 {
		s.logf("Refusing unknown product (0xC004F042)")
		ev.Rejected, ev.Error = true, eRetailBeta
		s.emitEvent(ev)
		return nil, eRetailBeta
	}

	if s.Opts.WhitelistingLevel&1 != 0 && index >= 0 {
		appIndex := int(s.Data.KmsItems[index].AppIndex)
		if appIndex < len(s.Data.AppItems) && !s.Data.AppItems[appIndex].GUID.equal(req.AppID) {
			s.logf("Refusing product with incorrect Application ID (0xC004F042)")
			ev.Rejected, ev.Error = true, eRetailBeta
			s.emitEvent(ev)
			return nil, eRetailBeta
		}
	}

	minAnswer := uint32(s.Data.Csvlk[ePidIndex].MinActiveClients)
	if requiredClients > minAnswer {
		resp.Count = requiredClients
	} else {
		resp.Count = minAnswer
	}

	pid, source := s.getEpid(ePidIndex, ePid)
	resp.PID = pid
	resp.Version = req.Version
	resp.CMID = req.CMID
	resp.ClientTime = req.ClientTime
	resp.VLActivationInterval = s.Opts.VLActivationInterval
	resp.VLRenewalInterval = s.Opts.VLRenewalInterval

	s.logf("KMS v%v.%v request from %s for %s (ePID source: %s)", req.majorVer(), req.minorVer(), req.Workstation(), ev.ProductName, source)

	ev.EPid = pid
	ev.Count = resp.Count
	s.emitEvent(ev)
	return resp, sOK
}

// getEpid selects the ePID to emit.
func (s *Server) getEpid(index int, defaultEPid string) (string, string) {
	if index >= len(s.epids) || s.epids[index] == "" {
		if s.Opts.RandomizationLevel == 2 {
			return s.Data.generateRandomPid(index, s.Opts.LCID, int32(s.Opts.HostBuild)), "randomized on every request"
		}
		return defaultEPid, "vlmcsd default"
	}
	return s.epids[index], "randomized at program start"
}

func (s *Server) logf(format string, args ...interface{}) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// baseResponse is the common response payload before version-specific wrapping.
type baseResponse struct {
	Version              uint32
	PID                  string
	CMID                 GUID
	ClientTime           uint64
	Count                uint32
	VLActivationInterval uint32
	VLRenewalInterval    uint32
}

func (s *Server) createResponseV4(req []byte, ip string) ([]byte, uint32) {
	if len(req) < RequestV4Size {
		return nil, eInvalidArg
	}
	request, err := parseRequest(req[0:RequestStructSize])
	if err != nil {
		return nil, eInvalidArg
	}
	base, hres := s.createResponseBase(request, ip)
	if hres != sOK {
		return nil, hres
	}

	pid := utf8ToUCS2LE(base.PID)
	pidSize := len(pid)

	buf := make([]byte, 0, 8+pidSize+36+16)
	buf = binary.LittleEndian.AppendUint32(buf, base.Version)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(pidSize))
	buf = append(buf, pid...)
	buf = append(buf, base.CMID[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, base.ClientTime)
	buf = binary.LittleEndian.AppendUint32(buf, base.Count)
	buf = binary.LittleEndian.AppendUint32(buf, base.VLActivationInterval)
	buf = binary.LittleEndian.AppendUint32(buf, base.VLRenewalInterval)

	mac := aesCmacV4(buf)
	buf = append(buf, mac[:]...)
	return buf, sOK
}

func (s *Server) createResponseV6(req []byte, ip string) ([]byte, uint32) {
	if len(req) < RequestV6Size {
		return nil, eInvalidArg
	}
	version := binary.LittleEndian.Uint32(req[0:4])
	v6 := (version >> 16) > 5

	key := aesKeyV5
	if v6 {
		key = aesKeyV6
	}
	cipher, err := rijndael.NewCipher(key, v6)
	if err != nil {
		return nil, eInvalidArg
	}

	// Decrypt the request IV + base + pad in place.
	cipher.DecryptCBCZeroIV(req[4 : 4+256])
	decryptedReqIV := req[4:20]

	request, err := parseRequest(req[20 : 20+RequestStructSize])
	if err != nil {
		return nil, eInvalidArg
	}
	base, hres := s.createResponseBase(request, ip)
	if hres != sOK {
		return nil, hres
	}

	pid := utf8ToUCS2LE(base.PID)
	pidSize := len(pid)

	postEpidSize := 84 // v5
	if v6 {
		postEpidSize = 124
	}
	encryptSize := 24 + pidSize + postEpidSize

	// Build the unencrypted body starting at the IV field.
	body := make([]byte, 0, encryptSize)
	// IV (16 bytes)
	if v6 {
		var iv [16]byte
		rand.Read(iv[:])
		body = append(body, iv[:]...)
	} else {
		body = append(body, decryptedReqIV...)
	}
	// ResponseBase.Version + PIDSize
	body = binary.LittleEndian.AppendUint32(body, base.Version)
	body = binary.LittleEndian.AppendUint32(body, uint32(pidSize))
	body = append(body, pid...)
	// CMID + ClientTime + Count + intervals
	body = append(body, base.CMID[:]...)
	body = binary.LittleEndian.AppendUint64(body, base.ClientTime)
	body = binary.LittleEndian.AppendUint32(body, base.Count)
	body = binary.LittleEndian.AppendUint32(body, base.VLActivationInterval)
	body = binary.LittleEndian.AppendUint32(body, base.VLRenewalInterval)

	// Random salt + SHA256 hash
	var salt [16]byte
	rand.Read(salt[:])
	saltHash := sha256.Sum256(salt[:])
	// RandomXoredIVs = salt XOR decrypted request IV
	xored := salt
	for i := 0; i < 16; i++ {
		xored[i] ^= decryptedReqIV[i]
	}
	body = append(body, xored[:]...)
	body = append(body, saltHash[:]...)

	if v6 {
		body = append(body, s.Opts.HWID[:]...)
		body = append(body, decryptedReqIV...)

		// Compute the v6 HMAC before encryption.
		ft := binary.LittleEndian.Uint64(body[40+pidSize : 48+pidSize])
		timeSlot := ft/timeC1*timeC2 + timeC3
		var ts [8]byte
		binary.LittleEndian.PutUint64(ts[:], timeSlot)
		slotHash := sha256.Sum256(ts[:])
		mac := hmac.New(sha256.New, slotHash[16:])
		mac.Write(body[:encryptSize-16])
		full := mac.Sum(nil)
		body = append(body, full[16:32]...)
	}

	// Encrypt the body (PKCS#7 padding, zero IV).
	encrypted := cipher.EncryptCBCZeroIV(body)

	out := make([]byte, 0, 4+len(encrypted))
	out = binary.LittleEndian.AppendUint32(out, version)
	out = append(out, encrypted...)
	return out, sOK
}

// utf8ToUCS2LE converts a string to little-endian UTF-16 with a trailing NUL.
func utf8ToUCS2LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, (len(units)+1)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	out = append(out, 0, 0)
	return out
}

// aesCmacV4 computes the KMS v4 message authentication code (CBC-MAC over a
// one-and-zeroes-padded message using a 160-bit Rijndael key).
func aesCmacV4(message []byte) [16]byte {
	cipher, _ := rijndael.NewCipher(aesKeyV4, false)
	paddedLen := (len(message)/16 + 1) * 16
	padded := make([]byte, paddedLen)
	copy(padded, message)
	padded[len(message)] = 0x80

	var mac [16]byte
	for i := 0; i < paddedLen; i += 16 {
		for j := 0; j < 16; j++ {
			mac[j] ^= padded[i+j]
		}
		cipher.EncryptBlock(mac[:], mac[:])
	}
	return mac
}
