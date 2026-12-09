package app

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/banfen321/paste/internal/export"
)

// exportPassphrase is 100 bits of randomness in four groups, e.g. ABCDE-FGHIJ-KLMNO-PQRST. The ZIP format derives
// its key with PBKDF2-SHA1 at 1000 iterations, so the passphrase is generated here and never chosen by the user.
func exportPassphrase() string {
	b := make([]byte, 13)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system RNG failing is not recoverable
	}
	s := base32.StdEncoding.EncodeToString(b)[:20]
	return s[0:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20]
}

// exportName makes an entry name from untrusted item data: no path parts, no control characters.
func exportName(it *Item, used map[string]bool) string {
	n := cleanName(it.Name)
	if n == "" {
		n = "text.txt"
	}
	n = strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(n)
	if it.E2E {
		n += ".e2e"
	}
	n = it.ID[:min(8, len(it.ID))] + "-" + n
	for used[n] {
		n = "x" + n
	}
	used[n] = true
	return "items/" + n
}

// handleExport streams every item of the caller as one AES-256 encrypted ZIP. A fresh authenticator code is required
// (a stolen session must not be enough to take everything), the passphrase is returned in a header and shown once.
// Items stored with browser-side E2E stay ciphertext: the server cannot open them.
func (a *App) handleExport(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	now, key := a.cfg.Now(), "stepup:"+u.Name
	if a.byUser.blocked(key, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	full, err := a.st.userByName(u.Name)
	if err != nil || !a.verifyTOTP(full, in.Code, now) {
		a.byUser.fail(key, now)
		jsonErr(w, http.StatusForbidden, "authenticator code invalid or already used; wait for the next code")
		return
	}
	a.byUser.reset(key)
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "another transfer is in progress, wait for it to finish")
		return
	}
	defer a.uploads.release(u.ID)
	items, err := a.st.listItems(u.ID, now)
	if err != nil {
		a.log.Printf("export list: %v", err)
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	pass := exportPassphrase()
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", `attachment; filename="paste-export.zip"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Paste-Passphrase", pass)
	h.Set("Access-Control-Expose-Headers", "X-Paste-Passphrase")
	zw := export.NewWriter(w, pass, now)
	type entry struct {
		ID      string `json:"id"`
		Path    string `json:"path"`
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		E2E     bool   `json:"e2e"`
		Created int64  `json:"created"`
		Expires int64  `json:"expires"`
	}
	var man []entry
	var total int64
	used := map[string]bool{}
	for i := range items {
		it := &items[i]
		path := exportName(it, used)
		if err := a.exportItem(zw, it, path); err != nil {
			// Headers are gone: abort the connection so the client sees a broken download, not a short archive.
			a.log.Printf("export aborted user=%d: %v", u.ID, err)
			panic(http.ErrAbortHandler)
		}
		man = append(man, entry{it.ID, path, it.Kind, it.Name, it.Size, it.E2E, it.Created, it.Expires})
		total += it.Size
	}
	mb, _ := json.MarshalIndent(map[string]any{"version": 1, "items": man}, "", " ")
	if err := zw.Add("manifest.json", int64(len(mb)), strings.NewReader(string(mb))); err != nil || zw.Close() != nil {
		a.log.Printf("export aborted user=%d: manifest", u.ID)
		panic(http.ErrAbortHandler)
	}
	a.log.Printf("export user=%d format=zip items=%d bytes=%d", u.ID, len(items), total) // counts only, never names
}

func (a *App) exportItem(zw *export.Writer, it *Item, path string) error {
	f, err := os.Open(a.blobPath(it.ID))
	if err != nil {
		return fmt.Errorf("open item: %w", err)
	}
	defer f.Close()
	dec, err := a.openItem(f, it.ID)
	if err != nil {
		return fmt.Errorf("decrypt item: %w", err)
	}
	return zw.Add(path, it.Size, io.LimitReader(dec, it.Size+1))
}
