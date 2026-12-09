package app

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
)

// Public links (docs/PROTOCOL.md 4.5). The browser encrypts in link mode (key in the URL fragment, never sent
// here) and uploads the envelope; anyone with the link can fetch the opaque bytes without an account.

const (
	// maxShareReads is the largest read limit a link can carry.
	maxShareReads = 1000
	envHeaderMin  = 26 // magic(4) fmt flags aead log2 (4) file_nonce(16) n_recipients(2)
)

// checkLinkEnvelope accepts only a link-mode envelope v2 header: a link that carried a device recipient or an
// unknown version is a client bug, and refusing it keeps arbitrary files out of the public endpoint.
func checkLinkEnvelope(h []byte) error {
	if len(h) < envHeaderMin || string(h[:4]) != "PST2" || h[4] != 2 {
		return badRequest("not an envelope v2")
	}
	if h[5]&1 == 0 || h[24] != 0 || h[25] != 0 {
		return badRequest("not a link-mode envelope")
	}
	return nil
}

func (a *App) handleShareCreate(w http.ResponseWriter, r *http.Request, u *User) {
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads in progress, wait for one to finish")
		return
	}
	defer a.uploads.release(u.ID)
	q := r.URL.Query()
	ttl, err := strconv.Atoi(q.Get("ttl"))
	if err != nil || ttl < 60 {
		jsonErr(w, http.StatusBadRequest, "ttl out of range") // links always expire
		return
	}
	reads, err := strconv.Atoi(q.Get("max_reads"))
	if q.Get("max_reads") == "" {
		reads, err = 0, nil
	}
	if err != nil || reads < 0 || reads > maxShareReads {
		jsonErr(w, http.StatusBadRequest, "max_reads out of range")
		return
	}
	if r.ContentLength > a.cfg.MaxFile { // link objects are sealed and read in streaming fashion: same limit as files
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	br := bufio.NewReaderSize(http.MaxBytesReader(w, r.Body, a.cfg.MaxFile), 4096)
	head, _ := br.Peek(envHeaderMin)
	if err := checkLinkEnvelope(head); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	it, err := a.storeItem(u.ID, newItem{Kind: "file", Name: "shared link", TTL: ttl, E2E: true}, br, r.ContentLength)
	var bad badRequest
	switch {
	case err == nil:
	case errors.As(err, &bad):
		jsonErr(w, http.StatusBadRequest, bad.Error())
		return
	case errors.Is(err, errTooLarge):
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	case errors.Is(err, errQuota):
		jsonErr(w, http.StatusInsufficientStorage, "quota exceeded")
		return
	default:
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	id, err := randomString(16)
	sh := Share{ID: id, ItemID: it.ID, Created: it.Created, Expires: it.Expires, MaxReads: reads}
	if err != nil || a.st.insertShare(u.ID, sh) != nil {
		a.dropItem(u.ID, it.ID)
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"id": id, "item": it.ID, "path": "/s/" + id, "expires": it.Expires, "maxReads": reads})
}

func (a *App) handleShareList(w http.ResponseWriter, _ *http.Request, u *User) {
	out, err := a.st.listShares(u.ID, a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, out)
}

// handleShareDelete revokes a link by deleting the stored object behind it.
func (a *App) handleShareDelete(w http.ResponseWriter, r *http.Request, u *User) {
	item, err := a.st.shareItem(u.ID, r.PathValue("id"))
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	a.dropItem(u.ID, item)
	jsonOK(w, map[string]bool{"ok": true})
}

// handleSharePage serves the viewer. It answers the same for every id, so it is no oracle for which links exist.
func (a *App) handleSharePage(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(a.static, "share.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

// handleShareRead returns the opaque envelope. No account, no cookies: every refusal is the same 404.
func (a *App) handleShareRead(w http.ResponseWriter, r *http.Request) {
	now, ip := a.cfg.Now(), a.clientIP(r)
	if a.pubMiss.blocked(ip, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	id := r.PathValue("id")
	owner, item, size, reads, limit, err := a.st.claimShare(id, now)
	if err != nil {
		a.pubMiss.fail(ip, now)
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(a.blobPath(item))
	if err != nil {
		a.st.releaseShare(id)
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	dec, derr := a.openItem(f, item)
	if derr != nil {
		dec = failReader{derr} // priming below fails and reports the object as unavailable
	}
	pr := &peekReader{r: dec}
	if err := pr.prime(); err != nil {
		a.log.Printf("share object %s unreadable: %v", item, err)
		a.st.releaseShare(id)
		jsonErr(w, http.StatusInternalServerError, "unavailable")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	if _, err := io.Copy(w, pr); err != nil {
		a.st.releaseShare(id) // the body did not reach the client: give the read back
		return
	}
	if limit > 0 && reads >= limit {
		a.dropItem(owner, item) // last allowed read delivered: the object is gone
	}
}
