package app

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/banfen321/paste/internal/blob"
)

// RekeyResult counts what Rekey did.
type RekeyResult struct {
	Items, Secrets, Current int // re-sealed items / TOTP secrets, and values already under the current key
	Failed                  []string
}

// Rekey re-seals every item file and TOTP secret that is still under an old master key with the current one
// (docs/PROTOCOL.md section 5). It is safe to run while the server is up and to run again after an interruption:
// each file is written beside the original, checked by reading it back with the current key alone, then renamed over it.
// Recovery codes are not touched: they are one-way hashes, so they keep working through the old key until the user
// issues new codes.
func (a *App) Rekey() (RekeyResult, error) {
	var res RekeyResult
	if len(a.cfg.OldKeys) == 0 {
		return res, errors.New("no old key configured: set PASTE_MASTER_KEYS=<new>,<old>")
	}
	rows, err := a.st.db.Query(`SELECT id FROM items UNION ALL SELECT id FROM inbox`)
	if err != nil {
		return res, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		switch n, err := a.rekeyItem(id); {
		case err != nil:
			res.Failed = append(res.Failed, fmt.Sprintf("item %s: %v", id, err))
		case n == 0:
			res.Current++
		default:
			res.Items++
		}
	}
	urows, err := a.st.db.Query(`SELECT id,name,totp_sealed FROM users`)
	if err != nil {
		return res, err
	}
	type u struct {
		id     int64
		name   string
		sealed []byte
	}
	var us []u
	for urows.Next() {
		var x u
		if err := urows.Scan(&x.id, &x.name, &x.sealed); err != nil {
			urows.Close()
			return res, err
		}
		us = append(us, x)
	}
	urows.Close()
	for _, x := range us {
		pt, idx, err := blob.OpenAny(a.keyring(), "totp:"+x.name, x.sealed)
		if err != nil {
			res.Failed = append(res.Failed, "user "+x.name+": TOTP secret unreadable")
			continue
		}
		if idx == 0 {
			res.Current++
			continue
		}
		sealed, err := blob.Seal(a.cfg.MasterKey, "totp:"+x.name, pt)
		if err == nil {
			_, err = a.st.db.Exec(`UPDATE users SET totp_sealed=? WHERE id=? AND totp_sealed=?`, sealed, x.id, x.sealed)
		}
		if err != nil {
			res.Failed = append(res.Failed, "user "+x.name+": "+err.Error())
			continue
		}
		res.Secrets++
	}
	return res, nil
}

// rekeyItem returns 1 when the item was re-sealed, 0 when it already used the current key (or has no file).
func (a *App) rekeyItem(id string) (int, error) {
	path := a.blobPath(id)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r, idx, err := blob.OpenReaderAny(f, a.keyring(), "item:"+id)
	if err != nil {
		return 0, errors.New("unreadable under every configured key")
	}
	if idx == 0 {
		return 0, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rekey-")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	key, _ := blob.DeriveKey(a.cfg.MasterKey, "item:"+id)
	w, _ := blob.NewWriter(tmp, key)
	before := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, before), r); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := w.Close(); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return 0, err
	}
	tmp.Close()
	// Read it back with the current key only before replacing the original.
	chk, err := os.Open(tmp.Name())
	if err != nil {
		return 0, err
	}
	defer chk.Close()
	cr, err := blob.NewReader(chk, key)
	if err != nil {
		return 0, err
	}
	after := sha256.New()
	if _, err := io.Copy(after, cr); err != nil || !bytes.Equal(after.Sum(nil), before.Sum(nil)) {
		return 0, errors.New("verification of the re-sealed copy failed; original kept")
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return 0, err
	}
	return 1, os.Rename(tmp.Name(), path)
}
