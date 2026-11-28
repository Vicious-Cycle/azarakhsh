package gas

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// xorKeyStream matches TunnelCrypto.xorKeyStream in Kotlin:
// SHA256(key || nonce || bigEndianUint32(counter))
func xorKeyStreamInto(dst, input, key, nonce []byte) {
	var counter uint32
	var ctrBuf [4]byte
	var sumBuf [sha256.Size]byte
	h := sha256.New()
	offset := 0
	for offset < len(input) {
		h.Reset()
		h.Write(key)
		h.Write(nonce)
		binary.BigEndian.PutUint32(ctrBuf[:], counter)
		h.Write(ctrBuf[:])
		block := h.Sum(sumBuf[:0])
		n := len(block)
		if rem := len(input) - offset; rem < n {
			n = rem
		}
		for i := 0; i < n; i++ {
			dst[offset+i] = input[offset+i] ^ block[i]
		}
		offset += n
		counter++
	}
}

func xorKeyStream(input, key, nonce []byte) []byte {
	out := make([]byte, len(input))
	xorKeyStreamInto(out, input, key, nonce)
	return out
}

// EncryptStreamHmac produces [16-byte nonce][32-byte hmac][ciphertext] matching TunnelCrypto.encryptStreamHmac.
func EncryptStreamHmac(plain []byte, secret string) ([]byte, error) {
	keySum := sha256.Sum256([]byte(secret))
	key := keySum[:]
	out := make([]byte, 16+32+len(plain))
	nonce := out[:16]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	cipher := out[48:]
	xorKeyStreamInto(cipher, plain, key, nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	mac.Write(cipher)
	mac.Sum(out[16:16])
	return out, nil
}

// MacOnly produces [16-byte nonce][32-byte hmac][plaintext] matching TunnelCrypto.macOnly.
func MacOnly(plain []byte, secret string) ([]byte, error) {
	keySum := sha256.Sum256([]byte(secret))
	key := keySum[:]
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	mac.Write(plain)
	tag := mac.Sum(nil)

	out := make([]byte, 16+32+len(plain))
	copy(out[:16], nonce)
	copy(out[16:48], tag)
	copy(out[48:], plain)
	return out, nil
}

// DecryptStreamHmac verifies HMAC-SHA256 and decrypts [16 nonce][32 hmac][ciphertext].
func DecryptStreamHmac(packet []byte, secret string) ([]byte, error) {
	if len(packet) < 48 {
		return nil, errors.New("packet too short")
	}
	keySum := sha256.Sum256([]byte(secret))
	key := keySum[:]
	nonce := packet[:16]
	tag := packet[16:48]
	cipher := packet[48:]

	mac := hmac.New(sha256.New, key)
	mac.Write(nonce)
	mac.Write(cipher)
	expected := mac.Sum(nil)
	if !hmac.Equal(tag, expected) {
		return nil, errors.New("hmac mismatch")
	}
	return xorKeyStream(cipher, key, nonce), nil
}

func compressGzip(data []byte) ([]byte, bool) {
	if len(data) < 32 {
		return data, false
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		return data, false
	}
	if err := gw.Close(); err != nil {
		return data, false
	}
	if buf.Len() < len(data) {
		return buf.Bytes(), true
	}
	return data, false
}

func decompressGzip(data []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return io.ReadAll(gr)
}
