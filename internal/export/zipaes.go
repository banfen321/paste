// Package export writes WinZip AES-256 (AE-2) archives, readable by 7-Zip and most archivers.
//
// The format is weak against password guessing (PBKDF2-HMAC-SHA1, 1000 iterations, and file names stay in clear),
// so callers must use a long random passphrase; see docs/PROTOCOL.md section 9. Entries are stored, not compressed:
// encrypted data does not shrink and a compression oracle is not worth the risk.
package export

import (
	"archive/zip"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // mandated by the WinZip AES format; used inside PBKDF2/HMAC only
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	saltLen   = 16
	pwvLen    = 2
	macLen    = 10
	overhead  = saltLen + pwvLen + macLen
	pbkdfIter = 1000
)

// Writer builds an encrypted zip on top of archive/zip.
type Writer struct {
	zw   *zip.Writer
	pass []byte
	now  time.Time
	rand io.Reader
}

// NewWriter encrypts every entry with passphrase. now is the modification time written to entries.
func NewWriter(w io.Writer, passphrase string, now time.Time) *Writer {
	return &Writer{zw: zip.NewWriter(w), pass: []byte(passphrase), now: now, rand: rand.Reader}
}

// Add writes one entry whose plaintext is exactly size bytes read from r. A shorter or longer source is an error:
// the archive is already partly written then, so the caller must treat the stream as failed.
func (w *Writer) Add(name string, size int64, r io.Reader) error {
	if size < 0 {
		return errors.New("export: negative size")
	}
	h := &zip.FileHeader{
		Name:               name,
		Method:             99,
		Flags:              0x1 | 0x800, // encrypted, UTF-8 name
		Modified:           w.now,
		CompressedSize64:   uint64(size) + overhead,
		UncompressedSize64: uint64(size),
		// 0x9901: AE-2 (version 2), vendor "AE", AES-256 (3), real method 0 (stored).
		Extra: []byte{0x01, 0x99, 7, 0, 2, 0, 'A', 'E', 3, 0, 0},
	}
	dst, err := w.zw.CreateRaw(h)
	if err != nil {
		return err
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(w.rand, salt); err != nil {
		return err
	}
	dk, err := pbkdf2.Key(sha1.New, string(w.pass), salt, pbkdfIter, 2*32+pwvLen)
	if err != nil {
		return err
	}
	encKey, macKey, pwv := dk[:32], dk[32:64], dk[64:]
	blk, err := aes.NewCipher(encKey)
	if err != nil {
		return err
	}
	mac := hmac.New(sha1.New, macKey)
	if _, err := dst.Write(append(salt, pwv...)); err != nil {
		return err
	}
	var ctr [16]byte // little-endian block counter starting at 1, unlike cipher.NewCTR
	var ks [16]byte
	buf := make([]byte, 32*1024)
	var done int64
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if done+int64(n) > size {
				return fmt.Errorf("export: %q is larger than its recorded size", name)
			}
			for i := 0; i < n; i += 16 {
				binary.LittleEndian.PutUint64(ctr[:8], uint64((done+int64(i))/16+1))
				blk.Encrypt(ks[:], ctr[:])
				end := min(i+16, n)
				for j := i; j < end; j++ {
					buf[j] ^= ks[j-i]
				}
			}
			mac.Write(buf[:n])
			if _, err := dst.Write(buf[:n]); err != nil {
				return err
			}
			done += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if done != size {
		return fmt.Errorf("export: %q is shorter than its recorded size", name)
	}
	_, err = dst.Write(mac.Sum(nil)[:macLen])
	return err
}

// Close writes the central directory.
func (w *Writer) Close() error { return w.zw.Close() }

// Decrypt reads one stored AE-2 entry back. It exists for tests and for the independent check of the format; it
// refuses a wrong passphrase (password verifier) and any modified data (MAC).
func Decrypt(raw []byte, passphrase string) ([]byte, error) {
	if len(raw) < overhead {
		return nil, errors.New("export: entry too short")
	}
	salt, pwv := raw[:saltLen], raw[saltLen:saltLen+pwvLen]
	data, tag := raw[saltLen+pwvLen:len(raw)-macLen], raw[len(raw)-macLen:]
	dk, err := pbkdf2.Key(sha1.New, passphrase, salt, pbkdfIter, 2*32+pwvLen)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(dk[64:], pwv) != 1 {
		return nil, errors.New("export: wrong passphrase")
	}
	mac := hmac.New(sha1.New, dk[32:64])
	mac.Write(data)
	if subtle.ConstantTimeCompare(mac.Sum(nil)[:macLen], tag) != 1 {
		return nil, errors.New("export: data was modified")
	}
	blk, _ := aes.NewCipher(dk[:32])
	out := make([]byte, len(data))
	var ctr, ks [16]byte
	for i := 0; i < len(data); i += 16 {
		binary.LittleEndian.PutUint64(ctr[:8], uint64(i/16+1))
		blk.Encrypt(ks[:], ctr[:])
		for j := i; j < min(i+16, len(data)); j++ {
			out[j] = data[j] ^ ks[j-i]
		}
	}
	return out, nil
}
