package peid

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
)

// Hash executable sections, with length framing, independent of packaging metadata.
func CodeHash(f io.ReaderAt, size int64) string {
	var dos [64]byte
	if _, e := f.ReadAt(dos[:], 0); e != nil || string(dos[:2]) != "MZ" {
		return ""
	}
	off := int64(binary.LittleEndian.Uint32(dos[60:]))
	var hdr [24]byte
	if off < 64 || off > 1<<20 {
		return ""
	}
	if _, e := f.ReadAt(hdr[:], off); e != nil || string(hdr[:4]) != "PE\x00\x00" {
		return ""
	}
	n := int(binary.LittleEndian.Uint16(hdr[6:]))
	if n == 0 || n > 96 {
		return ""
	}
	start := off + 24 + int64(binary.LittleEndian.Uint16(hdr[20:]))
	table := make([]byte, n*40)
	if _, e := f.ReadAt(table, start); e != nil {
		return ""
	}
	hash := sha256.New()
	hash.Write([]byte("NovaPE1"))
	var total int64
	for i := 0; i < n; i++ {
		part := table[40*i:]
		if binary.LittleEndian.Uint32(part[36:])&0x20000000 == 0 {
			continue
		}
		length := int64(binary.LittleEndian.Uint32(part[16:]))
		ptr := int64(binary.LittleEndian.Uint32(part[20:]))
		if length == 0 {
			continue
		}
		total += length
		if ptr < start+int64(len(table)) || ptr+length > size || total > 128<<20 {
			return ""
		}
		hash.Write(part[16:20])
		if _, e := io.CopyN(hash, io.NewSectionReader(f, ptr, length), length); e != nil {
			return ""
		}
	}
	if total == 0 {
		return ""
	}
	return hex.EncodeToString(hash.Sum(nil))
}
