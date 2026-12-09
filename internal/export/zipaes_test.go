package export

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var when = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func build(t *testing.T, pass string, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := NewWriter(&b, pass, when)
	for _, n := range []string{"a.txt", "dir/b.bin", "empty"} {
		if d, ok := files[n]; ok {
			if err := w.Add(n, int64(len(d)), bytes.NewReader(d)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func rawEntry(t *testing.T, z []byte, name string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			r, err := f.OpenRaw()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r)
			return b
		}
	}
	t.Fatalf("no entry %s", name)
	return nil
}

func files() map[string][]byte {
	big := make([]byte, 100_000) // crosses many 16-byte blocks and several read buffers
	for i := range big {
		big[i] = byte(i * 7)
	}
	return map[string][]byte{"a.txt": []byte("hello ключ"), "dir/b.bin": big, "empty": {}}
}

func TestRoundTripAndWrongPassphrase(t *testing.T) {
	f := files()
	z := build(t, "correct-passphrase", f)
	for n, want := range f {
		got, err := Decrypt(rawEntry(t, z, n), "correct-passphrase")
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: err=%v equal=%v", n, err, bytes.Equal(got, want))
		}
		if _, err := Decrypt(rawEntry(t, z, n), "wrong"); err == nil {
			t.Errorf("%s: wrong passphrase accepted", n)
		}
	}
	if bytes.Contains(z, []byte("hello")) {
		t.Error("plaintext visible in the archive")
	}
}

func TestTamperingIsDetected(t *testing.T) {
	z := build(t, "pw-pw-pw-pw", files())
	e := rawEntry(t, z, "a.txt")
	e[saltLen+pwvLen] ^= 1
	if _, err := Decrypt(e, "pw-pw-pw-pw"); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Errorf("flipped data byte: %v", err)
	}
	if _, err := Decrypt(e[:5], "x"); err == nil {
		t.Error("short entry accepted")
	}
}

func TestEntriesDifferPerSaltAndHeaderIsAE2(t *testing.T) {
	var b bytes.Buffer
	w := NewWriter(&b, "pw", when)
	w.Add("x", 3, strings.NewReader("abc"))
	w.Add("y", 3, strings.NewReader("abc"))
	w.Close()
	zr, _ := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if zr.File[0].Method != 99 || zr.File[0].CRC32 != 0 || zr.File[0].UncompressedSize64 != 3 {
		t.Errorf("header: %+v", zr.File[0].FileHeader)
	}
	if bytes.Equal(rawEntry(t, b.Bytes(), "x"), rawEntry(t, b.Bytes(), "y")) {
		t.Error("two entries with equal plaintext are identical: salt reused")
	}
}

func TestSizeMismatchIsAnError(t *testing.T) {
	for _, tc := range []struct {
		size int64
		data string
	}{{2, "abc"}, {5, "abc"}, {-1, ""}} {
		var b bytes.Buffer
		w := NewWriter(&b, "pw", when)
		if err := w.Add("x", tc.size, strings.NewReader(tc.data)); err == nil {
			t.Errorf("size %d data %q accepted", tc.size, tc.data)
		}
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

type failW struct{ n int }

func (f *failW) Write(p []byte) (int, error) {
	if f.n--; f.n < 0 {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func TestSourceAndSinkErrorsPropagate(t *testing.T) {
	w := NewWriter(io.Discard, "pw", when)
	if err := w.Add("x", 3, errReader{}); err != io.ErrClosedPipe {
		t.Errorf("source error: %v", err)
	}
	for n := 0; n < 4; n++ {
		w := NewWriter(&failW{n}, "pw", when)
		err := w.Add("x", 100_000, bytes.NewReader(make([]byte, 100_000)))
		if err == nil {
			err = w.Close()
		}
		if err == nil {
			t.Errorf("sink failing after %d writes went unnoticed", n)
		}
	}
}

// Independent check against a real archiver, when one is installed (CI installs p7zip; local runs may skip).
func TestSevenZipOpensTheArchive(t *testing.T) {
	sz, err := exec.LookPath("7zz")
	if err != nil {
		if sz, err = exec.LookPath("7z"); err != nil {
			t.Skip("7-Zip not installed")
		}
	}
	f := files()
	dir := t.TempDir()
	zp := filepath.Join(dir, "a.zip")
	os.WriteFile(zp, build(t, "correct-passphrase", f), 0o600)
	out := filepath.Join(dir, "out")
	if b, err := exec.Command(sz, "x", "-pcorrect-passphrase", "-o"+out, zp).CombinedOutput(); err != nil {
		t.Fatalf("7z: %v\n%s", err, b)
	}
	for n, want := range f {
		got, err := os.ReadFile(filepath.Join(out, n))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %v equal=%v", n, err, bytes.Equal(got, want))
		}
	}
	if b, err := exec.Command(sz, "t", "-pwrong", zp).CombinedOutput(); err == nil {
		t.Errorf("7z accepted a wrong passphrase:\n%s", b)
	}
}
