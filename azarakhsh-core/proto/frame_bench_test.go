package proto

import (
	"bytes"
	"io"
	"testing"
)

func BenchmarkWriteEncryptedFrame(b *testing.B) {
	k, _ := DeriveKeys("bench")
	payload := make([]byte, MaxChunkSize)
	f := &Frame{Flags: FlagDATA, StreamID: 1, Payload: payload}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		f.Seq = uint32(i)
		if err := WriteEncryptedFrame(io.Discard, k.AEAD, f, 48); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkReadEncryptedFrame(b *testing.B) {
	k, _ := DeriveKeys("bench")
	payload := make([]byte, MaxChunkSize)
	var buf bytes.Buffer
	if err := WriteEncryptedFrame(&buf, k.AEAD, &Frame{Flags: FlagDATA, StreamID: 1, Payload: payload}, 48); err != nil {
		b.Fatal(err)
	}
	raw := buf.Bytes()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ReadEncryptedFrame(bytes.NewReader(raw), k.AEAD); err != nil {
			b.Fatal(err)
		}
	}
}
