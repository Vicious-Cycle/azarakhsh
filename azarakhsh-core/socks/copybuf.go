package socks

import (
	"io"
	"sync"
)

// copyBufPool avoids a fresh 32 KiB buffer per relayed connection direction.
// io.CopyBuffer still takes the zero-copy fast paths (splice / WriteTo / ReadFrom)
// when the endpoints support them, and only uses the pooled buffer otherwise.
var copyBufPool = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
}
