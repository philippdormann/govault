// Package pgpagent serves the GPG keys of the unlocked vault to GnuPG
// clients over a local Assuan socket, so tools like git and mail
// clients can sign and decrypt with vault keys without the private
// key ever leaving GoVault. It speaks the subset of the GnuPG agent
// protocol those clients use: KEYINFO, HAVEKEY, SIGKEY/SETKEY,
// SETHASH and PKSIGN for signing, PKDECRYPT for decrypting.
package pgpagent

import (
	"bufio"
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

var (
	ErrReadOnly    = errors.New("pgpagent: keys are managed by the vault")
	ErrInUse       = errors.New("pgpagent: socket is already served by another process")
	ErrNotSocket   = errors.New("pgpagent: socket path exists and is not a socket")
	ErrUnsupported = errors.New("pgpagent: unix sockets are not supported on this platform")
)

// Assuan error codes, matching gpg-error values the real agent sends.
const (
	errNotFound = 67108891
	errUnknown  = 67109139
	errParam    = 67109144
	errGeneral  = 67108949

	agentVersion = "2.5.24"
)

const approvalTimeout = 60 * time.Second

// Key is a vault GPG key to serve. PrivateArmor must already be
// unlocked (no passphrase); protected keys are skipped.
type Key struct {
	PrivateArmor string
	Comment      string
}

type gripKey struct {
	grip        string
	fingerprint string
	priv        *packet.PrivateKey
	pub         *packet.PublicKey
}

type loadedKey struct {
	entity  *openpgp.Entity
	comment string
	grips   map[string]gripKey
}

type parkedKey struct {
	grip        string
	fingerprint string
	comment     string
}

// SignRequest identifies one requested private-key operation without
// exposing key material or the data being signed or decrypted.
type SignRequest struct {
	Comment     string
	Fingerprint string
	Operation   string // "Sign" or "Decrypt"
	Description string
	Locked      bool
}

// ConfirmUse approves or denies one operation. It must return false on
// cancellation and stop waiting when ctx is done.
type ConfirmUse func(ctx context.Context, request SignRequest) bool

type Server struct {
	path    string
	ln      net.Listener
	confirm ConfirmUse

	mu            sync.RWMutex
	followVault   bool
	locked        bool
	parked        []parkedKey
	unlockContext context.Context
	cancelUnlock  context.CancelFunc
	keys          []loadedKey
	keyContext    context.Context
	cancelKeys    context.CancelFunc
	conns         map[net.Conn]struct{}
	closed        bool
	wg            sync.WaitGroup
}

// Listen starts serving an empty agent on a user-private Unix socket.
func Listen(path string, confirm ConfirmUse) (*Server, error) {
	ln, err := listen(path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	unlockCtx, cancelUnlock := context.WithCancel(context.Background())
	s := &Server{
		path: path, ln: ln, confirm: confirm, keyContext: ctx, cancelKeys: cancel,
		conns: map[net.Conn]struct{}{}, unlockContext: unlockCtx, cancelUnlock: cancelUnlock,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *Server) Path() string { return s.path }

// SetKeys replaces the served keys and returns how many loaded. Keys
// that fail to parse, stay passphrase-protected, or have no computable
// keygrip are skipped.
func (s *Server) SetKeys(keys []Key, followVault bool) int {
	loaded := make([]loadedKey, 0, len(keys))
	for _, k := range keys {
		entity, err := pgp.UnlockEntity(k.PrivateArmor, "")
		if err != nil {
			continue
		}
		entry := loadedKey{entity: entity, comment: k.Comment, grips: map[string]gripKey{}}
		addGrip := func(pub *packet.PublicKey, priv *packet.PrivateKey) {
			if pub == nil || priv == nil || priv.Dummy() {
				return
			}
			grip, err := pgp.Keygrip(pub)
			if err != nil {
				return
			}
			fp := strings.ToUpper(hex.EncodeToString(pub.Fingerprint))
			entry.grips[grip] = gripKey{grip: grip, fingerprint: fp, priv: priv, pub: pub}
		}
		addGrip(entity.PrimaryKey, entity.PrivateKey)
		for _, sub := range entity.Subkeys {
			addGrip(sub.PublicKey, sub.PrivateKey)
		}
		if len(entry.grips) == 0 {
			continue
		}
		if entry.comment == "" {
			entry.comment = strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
		}
		loaded = append(loaded, entry)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return len(loaded)
	}
	s.resetKeyContext()
	if !followVault {
		s.resetUnlockContext()
	}
	s.followVault, s.locked, s.parked = followVault, false, nil
	s.keys = loaded
	s.mu.Unlock()
	return len(loaded)
}

// Clear drops every served key.
func (s *Server) Clear() { s.SetKeys(nil, false) }

// Lock wipes private keys. In follow-vault mode only public grips stay
// parked, so a client can select a key before the vault unlocks.
func (s *Server) Lock() {
	s.mu.Lock()
	if s.closed || s.locked {
		s.mu.Unlock()
		return
	}
	s.locked = true
	s.resetKeyContext()
	s.resetUnlockContext()
	if s.followVault {
		for _, k := range s.keys {
			for grip, gk := range k.grips {
				s.parked = append(s.parked, parkedKey{grip: grip, fingerprint: gk.fingerprint, comment: k.comment})
			}
		}
	}
	s.keys = nil
	s.mu.Unlock()
}

func (s *Server) resetKeyContext() {
	s.cancelKeys()
	s.keyContext, s.cancelKeys = context.WithCancel(context.Background())
}

func (s *Server) resetUnlockContext() {
	s.cancelUnlock()
	s.unlockContext, s.cancelUnlock = context.WithCancel(context.Background())
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancelKeys()
	s.cancelUnlock()
	s.parked = nil
	s.keys = nil
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveConn(conn)
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
	}
}

// --- per-connection Assuan session ---

type session struct {
	sigGrip  string
	decGrip  string
	desc     string
	message  string
	hashAlgo int
	digest   []byte
}

func (sess *session) reset() { *sess = session{} }

func (s *Server) serveConn(conn net.Conn) {
	r := bufio.NewReader(conn)
	_, _ = fmt.Fprintf(conn, "OK Pleased to meet you, process %d\n", os.Getpid())
	sess := &session{}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		if s.handleLine(conn, r, sess, line) {
			return
		}
	}
}

// handleLine processes one command line; it reports whether to close.
func (s *Server) handleLine(conn net.Conn, r *bufio.Reader, sess *session, raw []byte) bool {
	line := strings.TrimRight(string(raw), "\r\n")
	cmd, args, _ := strings.Cut(line, " ")
	writeOK := func() bool { _, _ = conn.Write([]byte("OK\n")); return false }
	switch cmd {
	case "NOP":
		return writeOK()
	case "BYE":
		_, _ = conn.Write([]byte("OK closing connection\n"))
		return true
	case "RESET":
		sess.reset()
		return writeOK()
	case "OPTION", "SETOWNER":
		return writeOK()
	case "GETINFO":
		return s.cmdGetInfo(conn, args)
	case "SCD":
		_, _ = conn.Write([]byte("ERR 100696144 Operation not supported by device <SCD>\n"))
		return false
	case "HAVEKEY":
		return s.cmdHaveKey(conn, args)
	case "KEYINFO":
		return s.cmdKeyInfo(conn, args)
	case "SIGKEY":
		sess.sigGrip = firstField(args)
		return s.selectKey(conn, sess.sigGrip)
	case "SETKEY":
		sess.decGrip = firstField(args)
		return s.selectKey(conn, sess.decGrip)
	case "SETKEYDESC", "SETDESC":
		sess.desc = unescapePlusArg(strings.TrimSpace(args))
		return writeOK()
	case "SETMESSAGE":
		sess.message = unescapePlusArg(strings.TrimSpace(args))
		return writeOK()
	case "SETHASH":
		fields := strings.Fields(args)
		if len(fields) != 2 {
			return s.writeErr(conn, errParam, "SETHASH needs an algorithm and a digest")
		}
		algo, err := strconv.Atoi(fields[0])
		if err != nil {
			return s.writeErr(conn, errParam, "invalid hash algorithm")
		}
		digest, err := hex.DecodeString(fields[1])
		if err != nil {
			return s.writeErr(conn, errParam, "invalid digest")
		}
		sess.hashAlgo, sess.digest = algo, digest
		return writeOK()
	case "PKSIGN", "PKAUTH":
		return s.cmdPkSign(conn, sess)
	case "PKDECRYPT":
		return s.cmdPkDecrypt(conn, r, sess)
	default:
		return s.writeErr(conn, errUnknown, "Unknown IPC command <GPG Agent>")
	}
}

func (s *Server) writeErr(conn net.Conn, code int, text string) bool {
	_, _ = fmt.Fprintf(conn, "ERR %d %s\n", code, text)
	return false
}

func firstField(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func (s *Server) cmdGetInfo(conn net.Conn, args string) bool {
	switch firstField(args) {
	case "version":
		_, _ = fmt.Fprintf(conn, "D %s\nOK\n", agentVersion)
	case "pid":
		_, _ = fmt.Fprintf(conn, "D %d\nOK\n", os.Getpid())
	default:
		return s.writeErr(conn, errParam, "IPC parameter error <GPG Agent> - unknown value for WHAT")
	}
	return false
}

// findGrip resolves a grip to its loaded key entry, or reports the
// parked (locked, follow-vault) entry.
func (s *Server) findGrip(grip string) (loadedKey, gripKey, parkedKey, bool) {
	grip = strings.ToUpper(grip)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.keys {
		if gk, ok := k.grips[grip]; ok {
			return k, gk, parkedKey{}, true
		}
		// Also accept primary/subkey fingerprints.
		for _, gk := range k.grips {
			if gk.fingerprint == grip {
				return k, gk, parkedKey{}, true
			}
		}
	}
	for _, p := range s.parked {
		if p.grip == grip || p.fingerprint == grip {
			return loadedKey{}, gripKey{}, p, true
		}
	}
	return loadedKey{}, gripKey{}, parkedKey{}, false
}

func (s *Server) allGrips() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var grips []string
	for _, k := range s.keys {
		for grip := range k.grips {
			grips = append(grips, grip)
		}
	}
	if s.locked {
		for _, p := range s.parked {
			grips = append(grips, p.grip)
		}
	}
	return grips
}

func (s *Server) cmdHaveKey(conn net.Conn, args string) bool {
	if strings.Contains(args, "--list") {
		var blob []byte
		for _, grip := range s.allGrips() {
			raw, err := hex.DecodeString(grip)
			if err == nil {
				blob = append(blob, raw...)
			}
		}
		_, _ = fmt.Fprintf(conn, "D %s\nOK\n", escapeData(blob))
		return false
	}
	grip := strings.ToUpper(firstField(args))
	if _, _, _, ok := s.findGrip(grip); ok {
		_, _ = conn.Write([]byte("OK\n"))
		return false
	}
	return s.writeErr(conn, errNotFound, "Not found <GPG Agent>")
}

func (s *Server) cmdKeyInfo(conn net.Conn, args string) bool {
	grip := strings.ToUpper(firstField(args))
	if len(grip) != 40 {
		return s.writeErr(conn, errParam, "IPC parameter error <GPG Agent> - invalid length of keygrip")
	}
	_, gk, parked, ok := s.findGrip(grip)
	if !ok {
		return s.writeErr(conn, errNotFound, "Not found <GPG Agent>")
	}
	resolved := grip
	if gk.grip != "" {
		resolved = gk.grip
	} else if parked.grip != "" {
		resolved = parked.grip
	}
	_, _ = fmt.Fprintf(conn, "S KEYINFO %s D - - - C - - -\nOK\n", resolved)
	return false
}

func (s *Server) selectKey(conn net.Conn, grip string) bool {
	if grip == "" {
		return s.writeErr(conn, errParam, "no keygrip given")
	}
	if _, _, _, ok := s.findGrip(grip); ok {
		_, _ = conn.Write([]byte("OK\n"))
		return false
	}
	return s.writeErr(conn, errNotFound, "Not found <GPG Agent>")
}

// confirmOp runs the approval callback for one operation on grip,
// resolving locked (follow-vault) requests against the parked keys.
// It returns the loaded entry and grip key to use, rechecked under the
// lock after approval.
func (s *Server) confirmOp(grip, operation, description string) (loadedKey, gripKey, context.Context, bool) {
	s.mu.RLock()
	locked := s.locked
	keyContext := s.keyContext
	if s.followVault {
		keyContext = s.unlockContext
	}
	s.mu.RUnlock()

	entry, gk, parked, ok := s.findGrip(grip)
	if !ok {
		return entry, gk, nil, false
	}
	req := SignRequest{Operation: operation, Description: description}
	if entry.entity != nil {
		req.Comment = entry.comment
		req.Fingerprint = gk.fingerprint
	} else {
		req.Comment = parked.comment
		req.Fingerprint = parked.fingerprint
		req.Locked = locked
	}
	ctx, cancel := context.WithTimeout(keyContext, approvalTimeout)
	defer cancel()
	if s.confirm == nil || ctx.Err() != nil || !s.confirm(ctx, req) {
		return entry, gk, nil, false
	}
	// Recheck eligibility: unlocking may have replaced the key set.
	entry, gk, _, ok = s.findGrip(grip)
	if !ok || entry.entity == nil || ctx.Err() != nil {
		return entry, gk, nil, false
	}
	return entry, gk, ctx, true
}

func hashAlgoToCrypto(n int) (crypto.Hash, bool) {
	switch n {
	case 2:
		return crypto.SHA1, true
	case 8:
		return crypto.SHA256, true
	case 9:
		return crypto.SHA384, true
	case 10:
		return crypto.SHA512, true
	case 11:
		return crypto.SHA224, true
	}
	return 0, false
}

func (s *Server) cmdPkSign(conn net.Conn, sess *session) bool {
	if sess.sigGrip == "" {
		return s.writeErr(conn, errParam, "no signing key selected")
	}
	hash, known := hashAlgoToCrypto(sess.hashAlgo)
	if !known || len(sess.digest) == 0 {
		return s.writeErr(conn, errParam, "no digest set (SETHASH)")
	}
	desc := sess.desc
	if desc == "" {
		desc = sess.message
	}
	_, gk, _, ok := s.confirmOp(sess.sigGrip, "Sign", desc)
	if !ok {
		return s.writeErr(conn, errGeneral, "signing request denied <GPG Agent>")
	}
	sig, err := pgp.SignDigest(gk.priv, hash, sess.digest)
	if err != nil {
		return s.writeErr(conn, errGeneral, err.Error())
	}
	sexp := buildSigSexp(sig.Algorithm, sig.R, sig.S, sig.Signature)
	_, _ = fmt.Fprintf(conn, "D %s\nOK\n", escapeData(sexp))
	return false
}

func (s *Server) cmdPkDecrypt(conn net.Conn, r *bufio.Reader, sess *session) bool {
	if sess.decGrip == "" {
		return s.writeErr(conn, errParam, "no decryption key selected")
	}
	desc := sess.desc
	if desc == "" {
		desc = sess.message
	}
	_, gk, _, ok := s.confirmOp(sess.decGrip, "Decrypt", desc)
	if !ok {
		return s.writeErr(conn, errGeneral, "decryption request denied <GPG Agent>")
	}
	_, _ = conn.Write([]byte("S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n"))
	var cipherData []byte
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return true
		}
		text := strings.TrimRight(string(line), "\r\n")
		if text == "END" {
			break
		}
		if text == "CAN" {
			return s.writeErr(conn, errGeneral, "decryption canceled <GPG Agent>")
		}
		if strings.HasPrefix(text, "D ") {
			cipherData = append(cipherData, unescapeData(text[2:])...)
		}
	}
	value, err := decryptEncVal(gk, cipherData)
	if err != nil {
		return s.writeErr(conn, errGeneral, err.Error())
	}
	// (5:value<len>:<value>)
	sexp := append([]byte("(5:value"), []byte(strconv.Itoa(len(value))+":")...)
	sexp = append(sexp, value...)
	sexp = append(sexp, ')')
	_, _ = fmt.Fprintf(conn, "D %s\nOK\n", escapeData(sexp))
	return false
}
