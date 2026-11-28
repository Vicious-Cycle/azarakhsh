package vless

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
)

const (
	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02
)

// visionConn implements VLESS xtls-rprx-vision stream padding/unpadding.
type visionConn struct {
	net.Conn
	uuid [16]byte

	wmu         sync.Mutex
	writeDirect bool
	writeUUID   bool
	writePkts   int
	sawTLS      bool

	rmu        sync.Mutex
	gotRespHdr bool
	readDirect bool
	readUUID   bool
	pendingEnd bool
	readBuf    []byte
}

// visionFramePool recycles the per-chunk write buffer (max chunk 8192 + 21 header
// + <512 padding fits in 16KB). Conn.Write must not retain its argument.
var visionFramePool = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

func newVisionConn(c net.Conn, uuid [16]byte) *visionConn {
	return &visionConn{Conn: c, uuid: uuid}
}

func (v *visionConn) Read(p []byte) (int, error) {
	v.rmu.Lock()
	defer v.rmu.Unlock()

	if !v.gotRespHdr {
		var h [2]byte
		if _, err := io.ReadFull(v.Conn, h[:]); err != nil {
			return 0, err
		}
		if h[0] != 0 {
			return 0, fmt.Errorf("vless: bad response version %d", h[0])
		}
		if h[1] > 0 {
			if _, err := io.CopyN(io.Discard, v.Conn, int64(h[1])); err != nil {
				return 0, err
			}
		}
		v.gotRespHdr = true
	}

	if len(v.readBuf) > 0 {
		n := copy(p, v.readBuf)
		v.readBuf = v.readBuf[n:]
		if len(v.readBuf) == 0 && v.pendingEnd {
			v.readDirect = true
			v.pendingEnd = false
		}
		return n, nil
	}

	if v.readDirect {
		return v.Conn.Read(p)
	}

	for {
		if !v.readUUID {
			var u [16]byte
			if _, err := io.ReadFull(v.Conn, u[:]); err != nil {
				return 0, err
			}
			v.readUUID = true
		}

		var hdr [5]byte
		if _, err := io.ReadFull(v.Conn, hdr[:]); err != nil {
			return 0, err
		}
		cmd := hdr[0]
		contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		paddingLen := int(binary.BigEndian.Uint16(hdr[3:5]))

		var content []byte
		if contentLen > 0 {
			content = make([]byte, contentLen)
			if _, err := io.ReadFull(v.Conn, content); err != nil {
				return 0, err
			}
		}
		if paddingLen > 0 {
			if _, err := io.CopyN(io.Discard, v.Conn, int64(paddingLen)); err != nil {
				return 0, err
			}
		}

		if cmd == visionCmdEnd || cmd == visionCmdDirect {
			if len(content) > 0 {
				v.pendingEnd = true
			} else {
				v.readDirect = true
			}
		}

		if len(content) > 0 {
			n := copy(p, content)
			if n < len(content) {
				v.readBuf = content[n:]
			} else if v.pendingEnd {
				v.readDirect = true
				v.pendingEnd = false
			}
			return n, nil
		}

		if v.readDirect {
			return v.Conn.Read(p)
		}
	}
}

func (v *visionConn) Write(p []byte) (int, error) {
	v.wmu.Lock()
	defer v.wmu.Unlock()

	if v.writeDirect {
		return v.Conn.Write(p)
	}

	total := len(p)
	off := 0
	for off < len(p) {
		chunkLen := len(p) - off
		if chunkLen > 8192 {
			chunkLen = 8192
		}
		chunk := p[off : off+chunkLen]
		off += chunkLen

		v.writePkts++
		isTLSAppData := len(chunk) >= 5 && chunk[0] == 0x17 && chunk[1] == 0x03 && chunk[2] == 0x03
		if len(chunk) >= 5 && (chunk[0] == 0x16 || chunk[0] == 0x14) && chunk[1] == 0x03 {
			v.sawTLS = true
		}

		cmd := visionCmdContinue
		if isTLSAppData && (v.sawTLS || v.writePkts > 1) {
			cmd = visionCmdDirect
		} else if v.writePkts >= 8 && !v.sawTLS {
			cmd = visionCmdEnd
		}

		padLen := visionPadLen(len(chunk))
		hdrSize := 5
		if !v.writeUUID {
			hdrSize += 16
		}
		fp := visionFramePool.Get().(*[]byte)
		frame := (*fp)[:hdrSize+len(chunk)+padLen]
		pos := 0
		if !v.writeUUID {
			copy(frame[pos:pos+16], v.uuid[:])
			pos += 16
			v.writeUUID = true
		}
		frame[pos] = cmd
		binary.BigEndian.PutUint16(frame[pos+1:pos+3], uint16(len(chunk)))
		binary.BigEndian.PutUint16(frame[pos+3:pos+5], uint16(padLen))
		pos += 5
		copy(frame[pos:pos+len(chunk)], chunk)
		if padLen > 0 {
			_, _ = rand.Read(frame[pos+len(chunk):])
		}

		_, werr := v.Conn.Write(frame)
		visionFramePool.Put(fp)
		if werr != nil {
			return 0, werr
		}
		if cmd == visionCmdDirect || cmd == visionCmdEnd {
			v.writeDirect = true
			if off < len(p) {
				if _, err := v.Conn.Write(p[off:]); err != nil {
					return off, err
				}
			}
			return total, nil
		}
	}
	return total, nil
}

func visionPadLen(contentLen int) int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	r := int(binary.BigEndian.Uint16(b[:]))
	if contentLen < 900 {
		return 200 + (r % 256)
	}
	return r % 128
}
