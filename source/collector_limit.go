package main

// Bound stdout before decoding. io.ErrShortWrite closes the read side of
// the pipe, the caller rejects the result and never decodes a JSON prefix.
import "io"

const outputLimit = 16 << 20

type boundedOutput struct {
	data     []byte
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.overflow || len(p) > outputLimit-len(b.data) {
		b.overflow = true
		return 0, io.ErrShortWrite
	}
	b.data = append(b.data, p...)
	return len(p), nil
}
