// Package rpc implements the DCE/RPC (MS-RPCE) server subset required to speak
// the Microsoft KMS activation protocol over TCP (ncacn_ip_tcp).
package rpc

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"time"
)

// Packet types.
const (
	ptRequest     = 0
	ptResponse    = 2
	ptFault       = 3
	ptBindReq     = 11
	ptBindAck     = 12
	ptAlterCtxReq = 14
	ptAlterCtxAck = 15
)

// Packet flags.
const (
	pfFirst = 1
	pfLast  = 2
)

const (
	headerSize = 16
	invalidCtx = uint16(0xFFFF)
	ncaUnkIf   = uint32(0x1C010003)
	maxFragLen = 5840
)

// Well-known DCE/RPC transfer syntax and interface identifiers (raw wire bytes).
var (
	interfaceUUID = [16]byte{0x75, 0x21, 0xC8, 0x51, 0x4E, 0x84, 0x50, 0x47, 0xB0, 0xD8, 0xEC, 0x25, 0x55, 0x55, 0xBC, 0x06}
	ndr32Syntax   = [16]byte{0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60}
	ndr64Syntax   = [16]byte{0x33, 0x05, 0x71, 0x71, 0xBA, 0xBE, 0x37, 0x49, 0x83, 0x19, 0xB5, 0xDB, 0xEF, 0x9C, 0xCC, 0x36}
	btfnSyntax    = [16]byte{0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
)

// Handler processes a single KMS request and returns the raw KMS response. A
// returned HRESULT >= 0x80000000 indicates the request was rejected.
type Handler func(req []byte, ip string) ([]byte, uint32)

type header struct {
	versionMajor byte
	versionMinor byte
	packetType   byte
	packetFlags  byte
	dataRep      uint32
	fragLength   uint16
	authLength   uint16
	callID       uint32
}

// Serve handles a single client connection until it closes or times out.
func Serve(conn net.Conn, ip string, handler Handler) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	var assocGroup uint32
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		assocGroup = binary.LittleEndian.Uint32(b[:])
	}

	ndrCtx, ndr64Ctx := invalidCtx, invalidCtx

	for {
		hdr, err := readHeader(conn)
		if err != nil {
			return
		}
		bodyLen := int(hdr.fragLength) - headerSize
		if bodyLen < 0 || bodyLen > maxFragLen {
			return
		}
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}

		switch hdr.packetType {
		case ptBindReq:
			resp := buildBindAck(body, assocGroup, localPort(conn), false, &ndrCtx, &ndr64Ctx)
			writePacket(conn, hdr, ptBindAck, resp)
		case ptAlterCtxReq:
			resp := buildBindAck(body, assocGroup, "", true, &ndrCtx, &ndr64Ctx)
			writePacket(conn, hdr, ptAlterCtxAck, resp)
		case ptRequest:
			resp, isFault := buildRequestResponse(body, &ndrCtx, &ndr64Ctx, ip, handler)
			if isFault {
				writeFault(conn, hdr)
				return
			}
			writePacket(conn, hdr, ptResponse, resp)
		default:
			return
		}
	}
}

func readHeader(conn net.Conn) (*header, error) {
	var buf [headerSize]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil {
		return nil, err
	}
	return &header{
		versionMajor: buf[0],
		versionMinor: buf[1],
		packetType:   buf[2],
		packetFlags:  buf[3],
		dataRep:      binary.LittleEndian.Uint32(buf[4:]),
		fragLength:   binary.LittleEndian.Uint16(buf[8:]),
		authLength:   binary.LittleEndian.Uint16(buf[10:]),
		callID:       binary.LittleEndian.Uint32(buf[12:]),
	}, nil
}

func writePacket(conn net.Conn, req *header, packetType byte, body []byte) {
	hdr := make([]byte, headerSize)
	hdr[0] = 5
	hdr[1] = 0
	hdr[2] = packetType
	hdr[3] = req.packetFlags | pfFirst | pfLast
	binary.LittleEndian.PutUint32(hdr[4:], req.dataRep)
	binary.LittleEndian.PutUint16(hdr[8:], uint16(headerSize+len(body)))
	binary.LittleEndian.PutUint16(hdr[10:], 0)
	binary.LittleEndian.PutUint32(hdr[12:], req.callID)

	_, _ = conn.Write(hdr)
	_, _ = conn.Write(body)
}

func writeFault(conn net.Conn, req *header) {
	body := make([]byte, 32)
	binary.LittleEndian.PutUint32(body[0:], 32) // AllocHint
	binary.LittleEndian.PutUint32(body[8:], ncaUnkIf)

	hdr := make([]byte, headerSize)
	hdr[0] = 5
	hdr[1] = 0
	hdr[2] = ptFault
	hdr[3] = pfFirst | pfLast | 0x20 // RPC_PF_NOT_EXEC
	binary.LittleEndian.PutUint32(hdr[4:], req.dataRep)
	binary.LittleEndian.PutUint16(hdr[8:], uint16(headerSize+len(body)))
	binary.LittleEndian.PutUint32(hdr[12:], req.callID)

	_, _ = conn.Write(hdr)
	_, _ = conn.Write(body)
}

func localPort(conn net.Conn) string {
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		return strconv.Itoa(a.Port)
	}
	return ""
}

// buildBindAck composes a bind_ack (or alter_context_resp) body.
func buildBindAck(req []byte, assocGroup uint32, port string, isAlter bool, ndrCtx, ndr64Ctx *uint16) []byte {
	maxXmitFrag := binary.LittleEndian.Uint16(req[0:])
	maxRecvFrag := binary.LittleEndian.Uint16(req[2:])
	numCtxItems := int(binary.LittleEndian.Uint32(req[8:]))

	ndr64Possible := false
	for i := 0; i < numCtxItems; i++ {
		item := req[12+i*44:]
		if len(item) < 44 {
			break
		}
		ts := item[24:40]
		if equal16(ts, ndr64Syntax[:]) {
			*ndr64Ctx = binary.LittleEndian.Uint16(item[0:])
			ndr64Possible = true
		} else if equal16(ts, ndr32Syntax[:]) {
			*ndrCtx = binary.LittleEndian.Uint16(item[0:])
		}
	}

	portNumberSize := 0
	if !isAlter {
		portNumberSize = len(port) + 1
	}

	var out []byte
	out = appendLe16(out, maxXmitFrag)
	out = appendLe16(out, maxRecvFrag)
	out = appendLe32(out, assocGroup)
	out = appendLe16(out, uint16(portNumberSize))
	if !isAlter {
		out = append(out, port...)
		out = append(out, 0)
	}
	// Pad the secondary-address field to a 4-byte boundary.
	secLen := 2 + portNumberSize
	for secLen%4 != 0 {
		out = append(out, 0)
		secLen++
	}
	out = appendLe32(out, uint32(numCtxItems))

	for i := 0; i < numCtxItems; i++ {
		item := req[12+i*44:]
		if len(item) < 44 {
			break
		}
		iface := item[4:20]
		ts := item[24:40]

		isIface := equal16(iface, interfaceUUID[:])
		ackResult := uint16(2) // RPC_BIND_NACK
		ackReason := uint16(1) // RPC_ABSTRACTSYNTAX_UNSUPPORTED
		if isIface {
			ackReason = 2 // RPC_SYNTAX_UNSUPPORTED
		}
		var echoTS [16]byte
		syntaxVersion := uint32(0)

		switch {
		case isIface && !ndr64Possible && equal16(ts, ndr32Syntax[:]):
			ackResult, ackReason = 0, 0
			echoTS = ndr32Syntax
			syntaxVersion = 2
		case isIface && ndr64Possible && equal16(ts, ndr64Syntax[:]):
			ackResult, ackReason = 0, 0
			echoTS = ndr64Syntax
			syntaxVersion = 1
		}

		out = appendLe16(out, ackResult)
		out = appendLe16(out, ackReason)
		out = append(out, echoTS[:]...)
		out = appendLe32(out, syntaxVersion)
	}
	return out
}

// buildRequestResponse composes a response PDU body for a KMS request.
func buildRequestResponse(body []byte, ndrCtx, ndr64Ctx *uint16, ip string, handler Handler) ([]byte, bool) {
	ctxID := binary.LittleEndian.Uint16(body[4:])

	var data []byte
	is64 := false
	switch {
	case ctxID == *ndr64Ctx && ctxID != invalidCtx:
		is64 = true
		data = body[24:]
	case ctxID == *ndrCtx && ctxID != invalidCtx:
		data = body[16:]
	default:
		return nil, true // unknown context -> fault
	}

	resp, hres := handler(data, ip)
	return buildResponseBody(ctxID, resp, hres, is64), false
}

func buildResponseBody(ctxID uint16, resp []byte, hres uint32, is64 bool) []byte {
	isErr := hres >= 0x80000000

	var ndr []byte
	if isErr {
		if is64 {
			ndr = appendLe64(ndr, 0)
			ndr = appendLe64(ndr, 0)
			ndr = appendLe32(ndr, hres)
		} else {
			ndr = appendLe32(ndr, 0)
			ndr = appendLe32(ndr, 0)
			ndr = appendLe32(ndr, hres)
		}
	} else if is64 {
		ndr = appendLe64(ndr, uint64(len(resp)))
		ndr = appendLe64(ndr, 0x00020000)
		ndr = appendLe64(ndr, uint64(len(resp)))
		ndr = append(ndr, resp...)
		ndr = appendLe32(ndr, 0)
	} else {
		ndr = appendLe32(ndr, uint32(len(resp)))
		ndr = appendLe32(ndr, 0x00020000)
		ndr = appendLe32(ndr, uint32(len(resp)))
		ndr = append(ndr, resp...)
		ndr = appendLe32(ndr, 0)
	}
	for len(ndr)%4 != 0 {
		ndr = append(ndr, 0)
	}

	out := make([]byte, 0, 8+len(ndr))
	out = appendLe32(out, uint32(len(ndr))) // AllocHint
	out = appendLe16(out, ctxID)            // ContextId
	out = append(out, 0, 0)                 // CancelCount + Pad1
	out = append(out, ndr...)
	return out
}

func equal16(a, b []byte) bool {
	if len(a) != 16 || len(b) != 16 {
		return false
	}
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func appendLe16(b []byte, v uint16) []byte {
	return append(b, byte(v), byte(v>>8))
}

func appendLe32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func appendLe64(b []byte, v uint64) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24), byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}
