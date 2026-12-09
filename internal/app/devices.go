package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/banfen321/paste/internal/blob"
)

// Device manifests, pairing requests and user-to-user objects (docs/PROTOCOL.md 7a). The server never holds a device
// private key and never decrypts these objects; it checks manifests (so a stolen session cannot add a device) and the
// recipient list of an object (so it only reaches devices of the named account), then stores bytes.

const (
	kemPKLen      = 1216
	sigPKLen      = 32 + 1952
	sigLen        = 64 + 3309
	mfMaxName     = 64
	mfMaxLabel    = 60
	mfMaxEntries  = 32
	recipientLen  = 1 + 16 + 1 + 1120 + 48
	maxRecipients = 256
	devRequestTTL = 15 * time.Minute
	devRequestMax = 5
	inboxTTL      = 7 * 24 * time.Hour
)

type mfEntry struct {
	KeyID            [16]byte
	Created, Revoked uint64
	Label            string
	KemPK, SigPK     []byte
}

type manifest struct {
	Counter uint64
	Name    string
	Entries []mfEntry
	Signer  [16]byte
}

type mfLink int

const (
	mfGenesis mfLink = iota
	mfNext
	mfReset
)

var errManifest = errors.New("invalid manifest")

func keyID(kemPK, sigPK []byte) (id [16]byte) {
	h := sha256.Sum256(append(append([]byte{}, kemPK...), sigPK...))
	copy(id[:], h[:16])
	return id
}

// parseManifest mirrors core/src/manifest.rs: exact length, no trailing bytes, valid UTF-8, bounded counts.
func parseManifest(b []byte) (*manifest, error) {
	take := func(n int) ([]byte, bool) {
		if len(b) < n {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	text := func(max int) (string, bool) {
		l, ok := take(1)
		if !ok || int(l[0]) > max {
			return "", false
		}
		s, ok := take(int(l[0]))
		return string(s), ok && utf8.Valid(s)
	}
	magic, ok := take(4)
	if !ok || string(magic) != "PSM1" {
		return nil, errManifest
	}
	c, ok := take(8)
	if !ok {
		return nil, errManifest
	}
	m := &manifest{Counter: binary.BigEndian.Uint64(c)}
	if m.Name, ok = text(mfMaxName); !ok || m.Name == "" {
		return nil, errManifest
	}
	n, ok := take(1)
	if !ok || n[0] == 0 || int(n[0]) > mfMaxEntries {
		return nil, errManifest
	}
	for range int(n[0]) {
		var e mfEntry
		kid, ok1 := take(16)
		cr, ok2 := take(8)
		rv, ok3 := take(8)
		if !ok1 || !ok2 || !ok3 {
			return nil, errManifest
		}
		copy(e.KeyID[:], kid)
		e.Created, e.Revoked = binary.BigEndian.Uint64(cr), binary.BigEndian.Uint64(rv)
		if e.Label, ok = text(mfMaxLabel); !ok {
			return nil, errManifest
		}
		kp, ok1 := take(kemPKLen)
		sp, ok2 := take(sigPKLen)
		if !ok1 || !ok2 {
			return nil, errManifest
		}
		e.KemPK, e.SigPK = bytes.Clone(kp), bytes.Clone(sp)
		m.Entries = append(m.Entries, e)
	}
	s, ok := take(16)
	if !ok || len(b) != 0 {
		return nil, errManifest
	}
	copy(m.Signer[:], s)
	return m, nil
}

func (m *manifest) entry(kid [16]byte) *mfEntry {
	for i := range m.Entries {
		if m.Entries[i].KeyID == kid {
			return &m.Entries[i]
		}
	}
	return nil
}

// active reports whether kid is a non-revoked device of the manifest.
func (m *manifest) active(kid [16]byte) bool {
	e := m.entry(kid)
	return e != nil && e.Revoked == 0
}

// verifyComposite checks signature id 0x03: Ed25519 and ML-DSA-65 over "paste/v2/sig" || 0x03 || len(ctx) || ctx || msg.
func verifyComposite(pk []byte, ctx string, msg, sig []byte) bool {
	if len(pk) != sigPKLen || len(sig) != sigLen {
		return false
	}
	m := append([]byte("paste/v2/sig"), 0x03, byte(len(ctx)))
	m = append(append(m, ctx...), msg...)
	edOK := ed25519.Verify(pk[:32], m, sig[:64])
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[32:])
	if err != nil {
		return false
	}
	return edOK && mldsa.Verify(mpk, m, sig[64:], nil) == nil
}

// checkManifest applies PROTOCOL.md 7a: the version is valid on its own and follows prev (nil = none yet).
func checkManifest(name string, prev *manifest, body, sig []byte) (*manifest, mfLink, error) {
	m, err := parseManifest(body)
	if err != nil {
		return nil, 0, err
	}
	if m.Name != name {
		return nil, 0, errManifest
	}
	for i, e := range m.Entries {
		if keyID(e.KemPK, e.SigPK) != e.KeyID {
			return nil, 0, errManifest
		}
		for _, o := range m.Entries[:i] {
			if o.KeyID == e.KeyID {
				return nil, 0, errManifest
			}
		}
	}
	signer := m.entry(m.Signer)
	if signer == nil || signer.Revoked != 0 || !verifyComposite(signer.SigPK, "manifest", body, sig) {
		return nil, 0, errManifest
	}
	freshRoot := len(m.Entries) == 1 && m.Signer == m.Entries[0].KeyID
	if prev == nil {
		if m.Counter != 1 || !freshRoot {
			return nil, 0, errManifest
		}
		return m, mfGenesis, nil
	}
	if m.Counter != prev.Counter+1 || prev.Counter == ^uint64(0) {
		return nil, 0, errManifest
	}
	if m.Entries[0].KeyID != prev.Entries[0].KeyID {
		if !freshRoot {
			return nil, 0, errManifest
		}
		return m, mfReset, nil
	}
	for _, pe := range prev.Entries {
		e := m.entry(pe.KeyID)
		if e == nil || e.Created != pe.Created || e.Label != pe.Label || !bytes.Equal(e.KemPK, pe.KemPK) ||
			!bytes.Equal(e.SigPK, pe.SigPK) || (pe.Revoked != 0 && e.Revoked != pe.Revoked) {
			return nil, 0, errManifest
		}
	}
	if !prev.active(m.Signer) {
		return nil, 0, errManifest
	}
	return m, mfNext, nil
}

// ---- store ----

type mfVersion struct {
	Counter uint64 `json:"counter"`
	Body    string `json:"body"`
	Sig     string `json:"sig"`
}

var mfB64 = base64.RawURLEncoding

func (s *store) manifestChain(uid int64, since uint64) ([]mfVersion, error) {
	rows, err := s.db.Query(`SELECT counter,body,sig FROM manifests WHERE user_id=? AND counter>? ORDER BY counter`, uid, int64(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []mfVersion{}
	for rows.Next() {
		var c int64
		var body, sig []byte
		if err := rows.Scan(&c, &body, &sig); err != nil {
			return nil, err
		}
		out = append(out, mfVersion{Counter: uint64(c), Body: mfB64.EncodeToString(body), Sig: mfB64.EncodeToString(sig)})
	}
	return out, rows.Err()
}

// latestManifest returns the newest verified version of the account, or nil if it has none.
func (s *store) latestManifest(uid int64) (*manifest, error) {
	var body []byte
	err := s.db.QueryRow(`SELECT body FROM manifests WHERE user_id=? ORDER BY counter DESC LIMIT 1`, uid).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseManifest(body)
}

// addManifest stores the next version; when recoveryHash is set the code is consumed in the same transaction.
// Pairing requests whose key is now in the manifest are removed. ok is false on a lost race or a used code.
func (s *store) addManifest(uid int64, m *manifest, body, sig []byte, recoveryHash string, now time.Time) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if recoveryHash != "" {
		r, err := tx.Exec(`UPDATE recovery_codes SET used_at=? WHERE user_id=? AND hash=? AND used_at=0`, now.Unix(), uid, recoveryHash)
		if err != nil {
			return false, err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return false, nil
		}
	}
	var exists int
	if err := tx.QueryRow(`SELECT count(*) FROM manifests WHERE user_id=? AND counter=?`, uid, int64(m.Counter)).Scan(&exists); err != nil {
		return false, err
	}
	if exists > 0 {
		return false, nil
	}
	if _, err := tx.Exec(`INSERT INTO manifests(user_id,counter,body,sig,created) VALUES(?,?,?,?,?)`,
		uid, int64(m.Counter), body, sig, now.Unix()); err != nil {
		return false, err
	}
	for _, e := range m.Entries {
		if _, err := tx.Exec(`DELETE FROM device_requests WHERE user_id=? AND key_id=?`, uid, hex.EncodeToString(e.KeyID[:])); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

type devRequest struct {
	ID      int64  `json:"id"`
	KeyID   string `json:"key_id"`
	KemPK   string `json:"kem_pk"`
	SigPK   string `json:"sig_pk"`
	Label   string `json:"label"`
	Created int64  `json:"created"`
}

func (s *store) devRequests(uid int64, now time.Time) ([]devRequest, error) {
	s.db.Exec(`DELETE FROM device_requests WHERE created<=?`, now.Add(-devRequestTTL).Unix())
	rows, err := s.db.Query(`SELECT id,key_id,kem_pk,sig_pk,label,created FROM device_requests WHERE user_id=? ORDER BY id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []devRequest{}
	for rows.Next() {
		var d devRequest
		var kp, sp []byte
		if err := rows.Scan(&d.ID, &d.KeyID, &kp, &sp, &d.Label, &d.Created); err != nil {
			return nil, err
		}
		d.KemPK, d.SigPK = mfB64.EncodeToString(kp), mfB64.EncodeToString(sp)
		out = append(out, d)
	}
	return out, rows.Err()
}

// InboxItem is one object sent to the account by a user (possibly itself, from another device).
type InboxItem struct {
	ID        string `json:"id"`
	Sender    string `json:"from"`
	SenderKey string `json:"from_key"`
	Size      int64  `json:"size"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
}

func (s *store) inbox(uid int64, now time.Time) ([]InboxItem, error) {
	rows, err := s.db.Query(`SELECT id,sender,sender_key,size,created,expires FROM inbox WHERE user_id=? AND expires>? ORDER BY created DESC`, uid, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InboxItem{}
	for rows.Next() {
		var it InboxItem
		if err := rows.Scan(&it.ID, &it.Sender, &it.SenderKey, &it.Size, &it.Created, &it.Expires); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *store) inboxItem(uid int64, id string, now time.Time) (InboxItem, error) {
	var it InboxItem
	err := s.db.QueryRow(`SELECT id,sender,sender_key,size,created,expires FROM inbox WHERE id=? AND user_id=? AND expires>?`, id, uid, now.Unix()).
		Scan(&it.ID, &it.Sender, &it.SenderKey, &it.Size, &it.Created, &it.Expires)
	return it, err
}

// ---- handlers ----

// GET /api/v2/manifest/{user}?since=N: the account's manifest versions after N (empty when it has no devices yet).
func (a *App) handleManifestGet(w http.ResponseWriter, r *http.Request, _ *User) {
	t, err := a.st.userByName(strings.ToLower(r.PathValue("user")))
	if err != nil {
		jsonErr(w, http.StatusNotFound, "no such user")
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	chain, err := a.st.manifestChain(t.ID, since)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"name": t.Name, "chain": chain})
}

// PUT /api/v2/manifest: publish the next version of the caller's manifest. The first version and a reset need a
// fresh authenticator code (a reset also an unused recovery code); later versions are authorised by the signature
// of an existing device.
func (a *App) handleManifestPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ Body, Sig, Code, Recovery string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	body, err1 := mfB64.DecodeString(in.Body)
	sig, err2 := mfB64.DecodeString(in.Sig)
	prev, err3 := a.st.latestManifest(u.ID)
	if err3 != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err1 != nil || err2 != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	m, link, err := checkManifest(u.Name, prev, body, sig)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "manifest refused")
		return
	}
	var recHash string
	if link != mfNext {
		// The first device of an account may be created without a fresh code right after signing in: the sign-in just
		// proved the same factors. Later (or after a reset) a code is required, so a stolen old session cannot do it.
		if !(link == mfGenesis && a.freshLogin(r)) && !a.stepUpCode(w, r, u, in.Code) {
			return
		}
		if link == mfReset {
			canon, ok := normalizeRecovery(in.Recovery)
			h, found := a.findRecoveryHash(u.ID, canon)
			if !ok || !found {
				a.log.Printf("device reset refused (recovery code) ip=%s", a.clientIP(r))
				jsonErr(w, http.StatusForbidden, "wrong recovery code")
				return
			}
			recHash = h
		}
	}
	ok, err := a.st.addManifest(u.ID, m, body, sig, recHash, a.cfg.Now())
	switch {
	case err != nil:
		jsonErr(w, http.StatusInternalServerError, "internal error")
	case !ok:
		jsonErr(w, http.StatusConflict, "manifest changed meanwhile, reload")
	default:
		a.log.Printf("manifest v%d for %s (%s)", m.Counter, u.Name, [...]string{"genesis", "next", "reset"}[link])
		jsonOK(w, map[string]any{"counter": m.Counter})
	}
}

// devLabel cleans a device label and cuts it to the manifest limit in bytes, on a rune boundary.
func devLabel(s string) string {
	s = cleanLabel(s)
	for len(s) > mfMaxLabel {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	if s = strings.TrimSpace(s); s == "" {
		return "device"
	}
	return s
}

// POST /api/v2/devices/requests: a new device asks to be added; another device of the account approves it.
func (a *App) handleDevRequestCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		KemPK string `json:"kem_pk"`
		SigPK string `json:"sig_pk"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	kp, err1 := mfB64.DecodeString(in.KemPK)
	sp, err2 := mfB64.DecodeString(in.SigPK)
	if err1 != nil || err2 != nil || len(kp) != kemPKLen || len(sp) != sigPKLen {
		jsonErr(w, http.StatusBadRequest, "bad keys")
		return
	}
	kid := keyID(kp, sp)
	if m, err := a.st.latestManifest(u.ID); err != nil || (m != nil && m.entry(kid) != nil) {
		jsonErr(w, http.StatusConflict, "device already in the manifest")
		return
	}
	now := a.cfg.Now()
	list, err := a.st.devRequests(u.ID, now)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(list) >= devRequestMax {
		jsonErr(w, http.StatusTooManyRequests, "too many pending device requests")
		return
	}
	var id int64
	if err := a.st.db.QueryRow(`INSERT INTO device_requests(user_id,key_id,kem_pk,sig_pk,label,created) VALUES(?,?,?,?,?,?) RETURNING id`,
		u.ID, hex.EncodeToString(kid[:]), kp, sp, devLabel(in.Label), now.Unix()).Scan(&id); err != nil {
		jsonErr(w, http.StatusConflict, "request already pending")
		return
	}
	jsonOK(w, map[string]any{"id": id, "key_id": hex.EncodeToString(kid[:])})
}

// GET /api/v2/devices/requests
func (a *App) handleDevRequests(w http.ResponseWriter, _ *http.Request, u *User) {
	list, err := a.st.devRequests(u.ID, a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, list)
}

// DELETE /api/v2/devices/requests/{id}
func (a *App) handleDevRequestDelete(w http.ResponseWriter, r *http.Request, u *User) {
	res, err := a.st.db.Exec(`DELETE FROM device_requests WHERE id=? AND user_id=?`, r.PathValue("id"), u.ID)
	if n, _ := rowsAffected(res, err); n == 0 {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func rowsAffected(r sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// envRecipients reads the start of a user-to-user envelope v2 (PROTOCOL.md 4.1) and returns its recipient key ids
// with the header bytes consumed. Only signed, device-addressed objects are accepted.
func envRecipients(r io.Reader) ([][16]byte, []byte, error) {
	fixed := make([]byte, 26)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, nil, errManifest
	}
	flags := fixed[5]
	if string(fixed[:4]) != "PST2" || fixed[4] != 2 || flags != 4 || fixed[6] != 1 || fixed[7] != 16 {
		return nil, nil, errManifest
	}
	n := int(binary.BigEndian.Uint16(fixed[24:26]))
	if n == 0 || n > maxRecipients {
		return nil, nil, errManifest
	}
	rec := make([]byte, n*recipientLen)
	if _, err := io.ReadFull(r, rec); err != nil {
		return nil, nil, errManifest
	}
	ids := make([][16]byte, n)
	for i := range n {
		e := rec[i*recipientLen:]
		if e[0] != 1 || e[17] != 1 {
			return nil, nil, errManifest
		}
		copy(ids[i][:], e[1:17])
	}
	return ids, append(fixed, rec...), nil
}

// POST /api/v2/send?to=<user>&from_key=<hex>&ttl=<s>: store a signed object for every device of `to`.
func (a *App) handleSend(w http.ResponseWriter, r *http.Request, u *User) {
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads in progress, wait for one to finish")
		return
	}
	defer a.uploads.release(u.ID)
	q := r.URL.Query()
	now := a.cfg.Now()
	ttl := inboxTTL
	if v := q.Get("ttl"); v != "" {
		s, err := strconv.Atoi(v)
		if err != nil || s < 60 || time.Duration(s)*time.Second > a.cfg.MaxTTL {
			jsonErr(w, http.StatusBadRequest, "ttl out of range")
			return
		}
		ttl = time.Duration(s) * time.Second
	}
	to, err := a.st.userByName(strings.ToLower(q.Get("to")))
	if err != nil {
		jsonErr(w, http.StatusNotFound, "no such user")
		return
	}
	var fromKey [16]byte
	if k, err := hex.DecodeString(q.Get("from_key")); err != nil || len(k) != 16 {
		jsonErr(w, http.StatusBadRequest, "bad from_key")
		return
	} else {
		copy(fromKey[:], k)
	}
	mine, err1 := a.st.latestManifest(u.ID)
	theirs, err2 := a.st.latestManifest(to.ID)
	if err1 != nil || err2 != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if mine == nil || !mine.active(fromKey) {
		jsonErr(w, http.StatusForbidden, "sending device is not in your manifest")
		return
	}
	if theirs == nil {
		jsonErr(w, http.StatusConflict, "recipient has no devices yet")
		return
	}
	if r.ContentLength > a.cfg.MaxFile {
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	body := http.MaxBytesReader(w, r.Body, a.cfg.MaxFile)
	ids, head, err := envRecipients(body)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "not a signed device envelope")
		return
	}
	toTarget := false
	for _, id := range ids {
		switch {
		case theirs.active(id):
			toTarget = true
		case mine.active(id):
		default:
			jsonErr(w, http.StatusBadRequest, "recipient key is not an active device")
			return
		}
	}
	if !toTarget {
		jsonErr(w, http.StatusBadRequest, "no device of the recipient is addressed")
		return
	}
	used, err := a.st.usedBytes(to.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if used+max(r.ContentLength, 0) > a.cfg.UserQuota {
		jsonErr(w, http.StatusInsufficientStorage, "recipient quota exceeded")
		return
	}
	id, err := randomString(18)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	n, err := a.writeBlob(id, io.MultiReader(bytes.NewReader(head), body))
	if err == nil && used+n > a.cfg.UserQuota {
		err = errQuota
	}
	if err == nil {
		_, err = a.st.db.Exec(`INSERT INTO inbox(id,user_id,sender,sender_key,size,created,expires) VALUES(?,?,?,?,?,?,?)`,
			id, to.ID, u.Name, hex.EncodeToString(fromKey[:]), n, now.Unix(), now.Add(ttl).Unix())
	}
	if err != nil {
		os.Remove(a.blobPath(id))
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		case errors.Is(err, errQuota):
			jsonErr(w, http.StatusInsufficientStorage, "recipient quota exceeded")
		default:
			a.log.Printf("send failed: %v", err)
			jsonErr(w, http.StatusBadRequest, "upload failed")
		}
		return
	}
	jsonOK(w, map[string]any{"id": id, "size": n})
}

// writeBlob seals r at rest under the current master key (context "item:"+id, shared by items and inbox objects:
// ids are unique across both, so openItem and Rekey handle either); returns the plaintext size.
func (a *App) writeBlob(id string, r io.Reader) (int64, error) {
	key, _ := blob.DeriveKey(a.cfg.MasterKey, "item:"+id)
	f, err := os.OpenFile(a.blobPath(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	enc, _ := blob.NewWriter(f, key)
	cr := &countReader{r: r}
	_, err = io.Copy(enc, cr)
	if err == nil {
		err = enc.Close()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return cr.n, err
}

// GET /api/v2/inbox
func (a *App) handleInbox(w http.ResponseWriter, _ *http.Request, u *User) {
	list, err := a.st.inbox(u.ID, a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, list)
}

// GET /api/v2/inbox/{id}: the envelope exactly as the sender uploaded it.
func (a *App) handleInboxRead(w http.ResponseWriter, r *http.Request, u *User) {
	it, err := a.st.inboxItem(u.ID, r.PathValue("id"), a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(a.blobPath(it.ID))
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	dec, derr := a.openItem(f, it.ID)
	if derr != nil {
		dec = failReader{derr}
	}
	pr := &peekReader{r: dec}
	if err := pr.prime(); err != nil {
		a.log.Printf("inbox %s unreadable: %v", it.ID, err)
		jsonErr(w, http.StatusInternalServerError, "item unreadable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(it.Size, 10))
	io.Copy(w, pr)
}

// DELETE /api/v2/inbox/{id}
func (a *App) handleInboxDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	res, err := a.st.db.Exec(`DELETE FROM inbox WHERE id=? AND user_id=?`, id, u.ID)
	if n, _ := rowsAffected(res, err); n == 0 {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	os.Remove(a.blobPath(id))
	jsonOK(w, map[string]bool{"ok": true})
}

// freshLoginWindow is how recent a sign-in must be to stand in for a step-up code when creating the first device.
const freshLoginWindow = 5 * time.Minute

// freshLogin reports whether the browser session of this request was created within freshLoginWindow.
func (a *App) freshLogin(r *http.Request) bool {
	c, err := r.Cookie(a.cookieName())
	if err != nil {
		return false
	}
	created, ok := a.st.sessionCreated(c.Value)
	return ok && a.cfg.Now().Sub(time.Unix(created, 0)) <= freshLoginWindow
}
