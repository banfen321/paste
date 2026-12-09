package app

import (
	"io"
	"os"

	"github.com/banfen321/paste/internal/blob"
)

// keyring returns the current master key first, then the previous ones (rotation, see docs/PROTOCOL.md section 5).
func (a *App) keyring() [][]byte { return append([][]byte{a.cfg.MasterKey}, a.cfg.OldKeys...) }

// openItem returns a reader for a stored item under whichever master key sealed it.
func (a *App) openItem(f *os.File, id string) (io.Reader, error) {
	r, _, err := blob.OpenReaderAny(f, a.keyring(), "item:"+id)
	return r, err
}

// failReader makes the first read fail with err, so callers that prime the stream turn an unreadable object into a 5xx.
type failReader struct{ err error }

func (f failReader) Read([]byte) (int, error) { return 0, f.err }
