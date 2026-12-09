package app

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/banfen321/paste/internal/blob"
)

// Multi-part upload: a CDN or proxy may cap one request body (Cloudflare free: 100 MB), so a client can send a file in parts
// of up to chunkMax bytes and finish with one call. Parts are sealed at rest while they wait in the spool directory; the
// finished item goes through storeItem like any other upload, so every limit, the quota and encryption at rest still apply.
const (
	chunkMax      = 64 << 20 // largest single part
	chunkParts    = 1 << 14  // most parts per upload
	chunkPending  = 3        // unfinished uploads per user
	chunkLifetime = 6 * time.Hour
)

type chunkUp struct {
	uid     int64
	m       newItem
	dir     string
	sizes   map[int]int64
	created time.Time
}

type chunkStore struct {
	mu sync.Mutex
	m  map[string]*chunkUp
}

func (c *chunkStore) total(u *chunkUp) (n int64) {
	for _, s := range u.sizes {
		n += s
	}
	return n
}

// sweep drops uploads nobody finished. Called with c.mu held.
func (c *chunkStore) sweep(now time.Time) {
	for id, u := range c.m {
		if now.Sub(u.created) > chunkLifetime {
			os.RemoveAll(u.dir)
			delete(c.m, id)
		}
	}
}

func (a *App) chunkGet(id string, uid int64) *chunkUp {
	a.chunks.mu.Lock()
	defer a.chunks.mu.Unlock()
	if u := a.chunks.m[id]; u != nil && u.uid == uid {
		return u
	}
	return nil
}

func (a *App) handleChunkInit(w http.ResponseWriter, r *http.Request, u *User) {
	q := r.URL.Query()
	ttl, err := strconv.Atoi(q.Get("ttl"))
	if err != nil {
		ttl = -1
	}
	m := newItem{Kind: q.Get("kind"), Name: q.Get("name"), TTL: ttl, E2E: q.Get("e2e") == "1", Burn: q.Get("burn") == "1"}
	if m.Kind != "file" {
		jsonErr(w, http.StatusBadRequest, "only files are sent in parts")
		return
	}
	if m.TTL < 0 || (m.TTL != 0 && m.TTL < 60) || time.Duration(m.TTL)*time.Second > a.cfg.MaxTTL {
		jsonErr(w, http.StatusBadRequest, "ttl out of range")
		return
	}
	id, err := randomString(18)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.chunks.mu.Lock()
	defer a.chunks.mu.Unlock()
	now := a.cfg.Now()
	a.chunks.sweep(now)
	pending := 0
	for _, c := range a.chunks.m {
		if c.uid == u.ID {
			pending++
		}
	}
	if pending >= chunkPending {
		jsonErr(w, http.StatusTooManyRequests, "too many unfinished uploads, finish or cancel one")
		return
	}
	dir := filepath.Join(a.cfg.DataDir, "spool", id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.log.Printf("spool: %v", err)
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if a.chunks.m == nil {
		a.chunks.m = map[string]*chunkUp{}
	}
	a.chunks.m[id] = &chunkUp{uid: u.ID, m: m, dir: dir, sizes: map[int]int64{}, created: now}
	jsonOK(w, map[string]any{"id": id, "chunk": chunkMax})
}

func (a *App) handleChunkPut(w http.ResponseWriter, r *http.Request, u *User) {
	up := a.chunkGet(r.PathValue("id"), u.ID)
	n, err := strconv.Atoi(r.PathValue("n"))
	if up == nil || err != nil || n < 0 || n >= chunkParts {
		jsonErr(w, http.StatusNotFound, "no such upload")
		return
	}
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads in progress, wait for one to finish")
		return
	}
	defer a.uploads.release(u.ID)
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, chunkMax))
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		jsonErr(w, http.StatusRequestEntityTooLarge, "part too large")
		return
	case err != nil:
		jsonErr(w, http.StatusBadRequest, "upload failed")
		return
	case len(data) == 0:
		jsonErr(w, http.StatusBadRequest, "empty part")
		return
	}
	a.chunks.mu.Lock()
	total := a.chunks.total(up) - up.sizes[n] + int64(len(data))
	a.chunks.mu.Unlock()
	if total > a.cfg.MaxFile {
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	used, err := a.st.usedBytes(u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if used+total > a.cfg.UserQuota {
		jsonErr(w, http.StatusInsufficientStorage, "quota exceeded")
		return
	}
	sealed, err := blob.Seal(a.cfg.MasterKey, "spool:"+filepath.Base(up.dir), data)
	if err == nil {
		err = os.WriteFile(filepath.Join(up.dir, strconv.Itoa(n)), sealed, 0o600)
	}
	if err != nil {
		a.log.Printf("spool write failed: %v", err)
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.chunks.mu.Lock()
	up.sizes[n] = int64(len(data))
	a.chunks.mu.Unlock()
	jsonOK(w, map[string]any{"ok": true})
}

// partReader streams the sealed parts back in order, one open at a time.
type partReader struct {
	a   *App
	up  *chunkUp
	n   int
	cur []byte
}

func (p *partReader) Read(b []byte) (int, error) {
	for len(p.cur) == 0 {
		if p.n >= len(p.up.sizes) {
			return 0, io.EOF
		}
		sealed, err := os.ReadFile(filepath.Join(p.up.dir, strconv.Itoa(p.n)))
		if err == nil {
			p.cur, err = blob.Open(p.a.cfg.MasterKey, "spool:"+filepath.Base(p.up.dir), sealed)
		}
		if err != nil {
			return 0, err
		}
		p.n++
	}
	n := copy(b, p.cur)
	p.cur = p.cur[n:]
	return n, nil
}

func (a *App) handleChunkComplete(w http.ResponseWriter, r *http.Request, u *User) {
	up := a.chunkGet(r.PathValue("id"), u.ID)
	if up == nil {
		jsonErr(w, http.StatusNotFound, "no such upload")
		return
	}
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads in progress, wait for one to finish")
		return
	}
	defer a.uploads.release(u.ID)
	a.chunks.mu.Lock()
	parts, total := len(up.sizes), a.chunks.total(up)
	complete := parts > 0
	for i := 0; i < parts; i++ {
		if _, ok := up.sizes[i]; !ok {
			complete = false
		}
	}
	a.chunks.mu.Unlock()
	if !complete {
		jsonErr(w, http.StatusBadRequest, "parts are missing")
		return
	}
	it, err := a.storeItem(u.ID, up.m, &partReader{a: a, up: up}, total)
	if err != nil && !errors.Is(err, errUpload) && !errors.As(err, new(badRequest)) && !errors.Is(err, errTooLarge) && !errors.Is(err, errQuota) {
		a.log.Printf("chunk complete failed: %v", err)
	}
	a.chunkDrop(r.PathValue("id"))
	storeResult(w, it, err)
}

func (a *App) chunkDrop(id string) {
	a.chunks.mu.Lock()
	defer a.chunks.mu.Unlock()
	if u := a.chunks.m[id]; u != nil {
		os.RemoveAll(u.dir)
		delete(a.chunks.m, id)
	}
}

func (a *App) handleChunkAbort(w http.ResponseWriter, r *http.Request, u *User) {
	if a.chunkGet(r.PathValue("id"), u.ID) == nil {
		jsonErr(w, http.StatusNotFound, "no such upload")
		return
	}
	a.chunkDrop(r.PathValue("id"))
	jsonOK(w, map[string]any{"ok": true})
}
