// Package fakekk is an in-memory KrakenKey for tests: the connector
// enrollment, token, and rotation routes, checked strictly against the API
// contract. Other routes go to Fallback.
package fakekk

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// PublicKey is an ed25519.PublicKey or a P-384 *ecdsa.PublicKey.
type PublicKey interface {
	Equal(crypto.PublicKey) bool
}

// Key algorithms, as the API names them.
const (
	AlgEd25519   = "ed25519"
	AlgECDSAP384 = "ecdsa-p384"
)

// Connector is a connector KrakenKey knows.
type Connector struct {
	ID        string
	Name      string
	PublicKey PublicKey
	// KeyAlgorithm is the algorithm stored with the key. Signed requests
	// are verified with it only, never with one the request names.
	KeyAlgorithm string
	Revoked      bool
	Version      string
	OS           string
	Arch         string
}

// Server is the fake.
type Server struct {
	t   *testing.T
	srv *httptest.Server
	URL string

	// Fallback serves every route not handled here. Requests to it carry
	// the bearer token; Authorized says which connector it belongs to.
	Fallback http.Handler
	// Now is KrakenKey's clock. Defaults to time.Now.
	Now func() time.Time
	// TokenTTL is the lifetime of issued keys. Default one hour.
	TokenTTL time.Duration
	// RotateStatus, if set, is returned by /connectors/rotate instead of
	// rotating.
	RotateStatus int
	// ReportStatus, if set, is returned by /connectors/report instead of
	// storing the report.
	ReportStatus int
	// RejectCertificateIDs are certificates the connector may not manage:
	// /connectors/report skips them and lists them in its answer.
	RejectCertificateIDs map[int]bool
	// ReportNoContent makes /connectors/report answer 204 with no body,
	// as an earlier version of the contract had it.
	ReportNoContent bool
	// ConfigStatus, if set, is returned by PUT and DELETE /connectors/config
	// instead of storing or clearing the summary.
	ConfigStatus int
	// Legacy makes the fake answer like KrakenKey before ECDSA P-384
	// identity keys: it knows only Ed25519, refuses other keys with that
	// version's validation error, refuses the newer fields, and sends no
	// keyAlgorithm(s) in its answers.
	Legacy bool
	// NoEd25519 is KK_CONNECTOR_ED25519_ALLOWED=false: Ed25519 enrollment
	// and key exchange get a 403 with code connector_key_algorithm_not_allowed,
	// but an Ed25519 connector can still rotate to P-384.
	NoEd25519 bool

	mu          sync.Mutex
	tokens      map[string]string // enrollment token -> connector name
	connectors  map[string]*Connector
	nonces      map[string]bool
	issued      map[string]string // api key -> connector id
	requests    []string
	tokenCalls  int
	rotateCalls int
	reports     []json.RawMessage
	configs     []json.RawMessage
	configCalls []string
}

// New starts a fake.
func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{t: t, tokens: map[string]string{}, connectors: map[string]*Connector{},
		nonces: map[string]bool{}, issued: map[string]string{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	s.URL = s.srv.URL
	t.Cleanup(s.srv.Close)
	return s
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// AddEnrollmentToken makes token valid once, for a connector named name.
func (s *Server) AddEnrollmentToken(token, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = name
}

// Connector returns a copy of a connector, or nil.
func (s *Server) Connector(id string) *Connector {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.connectors[id]; ok {
		cp := *c
		return &cp
	}
	return nil
}

// Revoke revokes a connector and every key issued to it.
func (s *Server) Revoke(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connectors[id].Revoked = true
	for k, cid := range s.issued {
		if cid == id {
			delete(s.issued, k)
		}
	}
}

// Requests returns "METHOD /path" for every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// TokenCalls returns the number of POST /connectors/token requests.
func (s *Server) TokenCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenCalls
}

// RotateCalls returns the number of POST /connectors/rotate requests.
func (s *Server) RotateCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateCalls
}

// Authorized returns the connector id that r's bearer token was issued
// to, or "" if it is not a connector-issued key.
func (s *Server) Authorized(r *http.Request) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issued[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
}

var (
	timestampRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	nonceRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func unauthorized(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusUnauthorized, map[string]any{"statusCode": 401, "message": msg, "error": "Unauthorized"})
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	s.mu.Unlock()

	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/connectors/") {
		switch r.URL.Path {
		case "/connectors/enroll":
			s.enroll(w, r)
			return
		case "/connectors/token":
			s.token(w, r)
			return
		case "/connectors/rotate":
			s.rotate(w, r)
			return
		case "/connectors/report":
			s.report(w, r)
			return
		}
	}
	if r.URL.Path == "/connectors/config" && (r.Method == http.MethodPut || r.Method == http.MethodDelete) {
		s.config(w, r)
		return
	}
	if s.Fallback != nil {
		s.Fallback.ServeHTTP(w, r)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func (s *Server) noBearer(r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		s.t.Errorf("%s sent an Authorization header", r.URL.Path)
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	s.noBearer(r)
	var body struct {
		Token, KeyAlgorithm, PublicKey, Version, OS, Arch string
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.t.Errorf("enroll: bad body: %v", err)
	}
	if body.Version == "" || body.OS == "" || body.Arch == "" {
		s.t.Errorf("enroll: version/os/arch missing: %+v", body)
	}
	if body.KeyAlgorithm == AlgEd25519 {
		s.t.Errorf("enroll: keyAlgorithm sent for an Ed25519 key; older KrakenKey versions refuse the field")
	}
	alg := body.KeyAlgorithm
	if alg == "" || s.Legacy {
		// That version's validation strips fields it doesn't know.
		alg = AlgEd25519
	}
	pub, err := parsePublicKey(alg, body.PublicKey)
	if err != nil && s.Legacy {
		// What that version's validation answers, before the token is
		// looked at.
		badRequest(w, "publicKey must be the base64 of a 32-byte Ed25519 public key")
		return
	}
	if err != nil {
		s.t.Errorf("enroll: %v", err)
		badRequest(w, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if alg == AlgEd25519 && s.NoEd25519 {
		s.algorithmRefused(w)
		return
	}
	name, ok := s.tokens[body.Token]
	if !ok {
		unauthorized(w, "Invalid enrollment token")
		return
	}
	delete(s.tokens, body.Token)
	id := newUUID()
	s.connectors[id] = &Connector{ID: id, Name: name, PublicKey: pub, KeyAlgorithm: alg,
		Version: body.Version, OS: body.OS, Arch: body.Arch}
	resp := map[string]string{"connectorId": id, "name": name}
	if !s.Legacy {
		resp["keyAlgorithm"] = alg
	}
	writeJSON(w, http.StatusOK, resp)
}

func badRequest(w http.ResponseWriter, msgs ...string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"statusCode": 400, "message": msgs, "error": "Bad Request"})
}

// acceptedAlgorithms is what the fake accepts for keys, preferred first.
func (s *Server) acceptedAlgorithms() []string {
	if s.NoEd25519 {
		return []string{AlgECDSAP384}
	}
	return []string{AlgECDSAP384, AlgEd25519}
}

func (s *Server) algorithmRefused(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]any{
		"statusCode":    403,
		"error":         "Forbidden",
		"message":       "Ed25519 connector keys are not accepted here; use ECDSA P-384",
		"code":          "connector_key_algorithm_not_allowed",
		"keyAlgorithms": s.acceptedAlgorithms(),
	})
}

// parsePublicKey decodes a public key in the API's encoding for alg: the
// raw 32 bytes for Ed25519, the SubjectPublicKeyInfo DER of an
// uncompressed point for P-384, both in standard padded base64.
func parsePublicKey(alg, b64 string) (PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != b64 {
		return nil, fmt.Errorf("public key %q is not standard padded base64", b64)
	}
	switch alg {
	case AlgEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("Ed25519 public key %q is not 32 bytes", b64)
		}
		return ed25519.PublicKey(raw), nil
	case AlgECDSAP384:
		if len(raw) != 120 {
			return nil, fmt.Errorf("P-384 public key is %d bytes, not the 120 of an uncompressed SPKI", len(raw))
		}
		k, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("P-384 public key is not SPKI DER: %w", err)
		}
		pub, ok := k.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() {
			return nil, fmt.Errorf("public key is not ECDSA P-384")
		}
		return pub, nil
	}
	return nil, fmt.Errorf("unknown key algorithm %q", alg)
}

// verify checks a base64 signature by the rules of alg, and only those.
func verify(alg string, pub PublicKey, msg []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	switch alg {
	case AlgEd25519:
		k, ok := pub.(ed25519.PublicKey)
		return ok && len(sig) == ed25519.SignatureSize && ed25519.Verify(k, msg, sig)
	case AlgECDSAP384:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P384() {
			return false
		}
		digest := sha512.Sum384(msg)
		return ecdsa.VerifyASN1(k, digest[:], sig)
	}
	return false
}

// checkAssertion verifies the parts every signed request shares and
// returns the connector, or nil with a 401 written. msgFor builds the
// signed message for the connector's stored algorithm; extra, if set,
// is one more check on the connector and that message.
func (s *Server) checkAssertion(w http.ResponseWriter, connectorID, timestamp, nonce, signature string,
	msgFor func(c *Connector) []byte, extra func(c *Connector, msg []byte) bool,
) *Connector {
	if !timestampRe.MatchString(timestamp) {
		s.t.Errorf("timestamp %q is not RFC 3339 UTC with second precision", timestamp)
	}
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || !nonceRe.MatchString(nonce) || len(raw) < 16 || len(nonce) > 64 {
		s.t.Errorf("nonce %q is not unpadded base64url of 16+ bytes, at most 64 characters", nonce)
	}
	if _, err := base64.StdEncoding.DecodeString(signature); err != nil {
		s.t.Errorf("signature is not standard base64")
	}

	c, ok := s.connectors[connectorID]
	if !ok || c.Revoked {
		unauthorized(w, "Invalid connector credentials")
		return nil
	}
	ts, err := time.Parse(time.RFC3339, timestamp)
	if err != nil || ts.Sub(s.now()).Abs() > 300*time.Second {
		unauthorized(w, "Invalid connector credentials")
		return nil
	}
	msg := msgFor(c)
	if !verify(c.KeyAlgorithm, c.PublicKey, msg, signature) {
		unauthorized(w, "Invalid connector credentials")
		return nil
	}
	if extra != nil && !extra(c, msg) {
		unauthorized(w, "Invalid connector credentials")
		return nil
	}
	if s.nonces[connectorID+"/"+nonce] {
		unauthorized(w, "Invalid connector credentials")
		return nil
	}
	s.nonces[connectorID+"/"+nonce] = true
	return c
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.noBearer(r)
	var body struct{ ConnectorID, Timestamp, Nonce, Signature string }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.t.Errorf("token: bad body: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenCalls++
	// The canonical messages, written out here rather than shared with the
	// connector's code, so a change on either side shows up.
	msgFor := func(c *Connector) []byte {
		if c.KeyAlgorithm == AlgEd25519 {
			return []byte("KRAKENKEY-CONNECTOR-TOKEN-V1\n" + body.ConnectorID + "\n" + body.Timestamp + "\n" + body.Nonce)
		}
		return []byte("KRAKENKEY-CONNECTOR-TOKEN-V2\n" + c.KeyAlgorithm + "\n" + body.ConnectorID + "\n" +
			body.Timestamp + "\n" + body.Nonce)
	}
	c := s.checkAssertion(w, body.ConnectorID, body.Timestamp, body.Nonce, body.Signature, msgFor, nil)
	if c == nil {
		return
	}
	if c.KeyAlgorithm == AlgEd25519 && s.NoEd25519 {
		s.algorithmRefused(w)
		return
	}
	ttl := s.TokenTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	key := "kk_" + randHex(24)
	s.issued[key] = body.ConnectorID
	resp := map[string]any{
		"apiKey":    key,
		"expiresAt": s.now().Add(ttl).UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	if !s.Legacy {
		resp["keyAlgorithm"] = c.KeyAlgorithm
		resp["keyAlgorithms"] = s.acceptedAlgorithms()
	}
	writeJSON(w, http.StatusOK, resp)
}

// LiveKeys returns how many issued keys of a connector are still live.
func (s *Server) LiveKeys(connectorID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range s.issued {
		if id == connectorID {
			n++
		}
	}
	return n
}

func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	s.noBearer(r)
	var body struct {
		ConnectorID, NewKeyAlgorithm, NewPublicKey, Timestamp, Nonce, Signature, NewKeySignature string
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.t.Errorf("rotate: bad body: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rotateCalls++
	if s.RotateStatus != 0 {
		writeJSON(w, s.RotateStatus, map[string]any{"statusCode": s.RotateStatus, "message": "rotation refused"})
		return
	}
	if s.Legacy {
		// That version's validation strips fields it doesn't know.
		body.NewKeyAlgorithm, body.NewKeySignature = "", ""
	}
	newAlg := body.NewKeyAlgorithm
	if newAlg == "" {
		newAlg = AlgEd25519
	}
	newPub, err := parsePublicKey(newAlg, body.NewPublicKey)
	if err != nil && s.Legacy {
		badRequest(w, "newPublicKey must be the base64 of a 32-byte Ed25519 public key")
		return
	}
	if err != nil {
		s.t.Errorf("rotate: %v", err)
		badRequest(w, err.Error())
		return
	}
	v2 := func(c *Connector) bool { return c.KeyAlgorithm != AlgEd25519 || newAlg != AlgEd25519 }
	msgFor := func(c *Connector) []byte {
		if !v2(c) {
			return []byte("KRAKENKEY-CONNECTOR-ROTATE-V1\n" + body.ConnectorID + "\n" + body.NewPublicKey + "\n" +
				body.Timestamp + "\n" + body.Nonce)
		}
		return []byte("KRAKENKEY-CONNECTOR-ROTATE-V2\n" + c.KeyAlgorithm + "\n" + newAlg + "\n" + body.ConnectorID + "\n" +
			body.NewPublicKey + "\n" + body.Timestamp + "\n" + body.Nonce)
	}
	// The new key must sign the same message: proof the connector holds it.
	newKeySigned := func(c *Connector, msg []byte) bool {
		if !v2(c) {
			if body.NewKeyAlgorithm != "" || body.NewKeySignature != "" {
				s.t.Errorf("rotate: an Ed25519 to Ed25519 rotation sent newKeyAlgorithm or newKeySignature")
			}
			return true
		}
		return verify(newAlg, newPub, msg, body.NewKeySignature)
	}
	c := s.checkAssertion(w, body.ConnectorID, body.Timestamp, body.Nonce, body.Signature, msgFor, newKeySigned)
	if c == nil {
		return
	}
	if c.PublicKey.Equal(newPub) {
		badRequest(w, "newPublicKey is the current key")
		return
	}
	if newAlg == AlgEd25519 && c.KeyAlgorithm != AlgEd25519 {
		badRequest(w, "an ECDSA P-384 identity key can't be replaced by an Ed25519 key")
		return
	}
	if newAlg == AlgEd25519 && s.NoEd25519 {
		s.algorithmRefused(w)
		return
	}
	c.PublicKey, c.KeyAlgorithm = newPub, newAlg
	// Like KrakenKey, rotating revokes every key issued so far.
	for k, cid := range s.issued {
		if cid == c.ID {
			delete(s.issued, k)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// Reports returns the raw bodies of the reports accepted so far.
func (s *Server) Reports() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]json.RawMessage(nil), s.reports...)
}

var (
	labelRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	serialRe = regexp.MustCompile(`^[0-9a-fA-F]{1,64}$`)
	states   = map[string]bool{"pending": true, "staged": true, "activated": true, "verified": true,
		"activated_unverifiable": true, "failed": true, "rolled_back": true}
)

// report checks a status report against the contract, field by field, and
// stores it.
func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	if s.Authorized(r) == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"statusCode": 403, "message": "Reports need a connector key"})
		return
	}
	var raw json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		s.t.Errorf("report: bad body: %v", err)
	}
	var body map[string]json.RawMessage
	_ = json.Unmarshal(raw, &body)
	allowed(s.t, "report", body, "version", "os", "arch", "certificates")
	for _, k := range []string{"version", "os", "arch"} {
		var v string
		if json.Unmarshal(body[k], &v) != nil || v == "" {
			s.t.Errorf("report: %s missing", k)
		}
	}
	var certs []map[string]json.RawMessage
	if err := json.Unmarshal(body["certificates"], &certs); err != nil || len(certs) > 500 {
		s.t.Errorf("report: certificates: %v (%d)", err, len(certs))
	}
	accepted, rejected := 0, []int{}
	for _, c := range certs {
		allowed(s.t, "report certificate", c, "certificateId", "targets")
		var id int
		if json.Unmarshal(c["certificateId"], &id) != nil || id <= 0 {
			s.t.Errorf("report: certificateId %s", c["certificateId"])
		}
		if s.RejectCertificateIDs[id] {
			rejected = append(rejected, id)
		} else {
			accepted++
		}
		var targets []map[string]json.RawMessage
		if err := json.Unmarshal(c["targets"], &targets); err != nil || targets == nil || len(targets) > 50 {
			s.t.Errorf("report: targets of %d: %v (%d)", id, err, len(targets))
		}
		for _, t := range targets {
			allowed(s.t, "report target", t, "label", "state", "serial", "error", "updatedAt")
			var label, state, serial, errText, updated string
			_ = json.Unmarshal(t["label"], &label)
			_ = json.Unmarshal(t["state"], &state)
			_ = json.Unmarshal(t["updatedAt"], &updated)
			if !labelRe.MatchString(label) || !states[state] {
				s.t.Errorf("report: target %q state %q", label, state)
			}
			if _, err := time.Parse(time.RFC3339, updated); err != nil || !strings.HasSuffix(updated, "Z") {
				s.t.Errorf("report: updatedAt %q", updated)
			}
			if v, ok := t["serial"]; ok {
				if json.Unmarshal(v, &serial) != nil || !serialRe.MatchString(serial) {
					s.t.Errorf("report: serial %s", v)
				}
			}
			if v, ok := t["error"]; ok {
				if json.Unmarshal(v, &errText) != nil || errText == "" || len(utf16.Encode([]rune(errText))) > 200 {
					s.t.Errorf("report: error %s", v)
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ReportStatus != 0 {
		writeJSON(w, s.ReportStatus, map[string]any{"statusCode": s.ReportStatus, "message": "report refused"})
		return
	}
	s.reports = append(s.reports, raw)
	if s.ReportNoContent {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": accepted, "rejectedCertificateIds": rejected})
}

func allowed(t *testing.T, what string, m map[string]json.RawMessage, keys ...string) {
	for k := range m {
		ok := false
		for _, a := range keys {
			ok = ok || k == a
		}
		if !ok {
			t.Errorf("%s: unexpected field %q", what, k)
		}
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newUUID() string {
	h := randHex(16)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ConfigSummaries returns the raw bodies of the config summaries stored so
// far, oldest first.
func (s *Server) ConfigSummaries() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]json.RawMessage(nil), s.configs...)
}

// ConfigCalls returns the method of every /connectors/config request with
// a connector key, answered or not.
func (s *Server) ConfigCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.configCalls...)
}

var (
	hashRe        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pluginNameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	settingKeyRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	pluginSources = map[string]bool{"bundled": true, "data_dir": true, "path": true, "builtin": true}
)

// config checks PUT /connectors/config against the contract, field by
// field, and stores the summary; DELETE clears it.
func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	if s.Authorized(r) == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"statusCode": 403, "message": "Config summaries need a connector key"})
		return
	}
	s.mu.Lock()
	s.configCalls = append(s.configCalls, r.Method)
	status := s.ConfigStatus
	s.mu.Unlock()
	if r.Method == http.MethodDelete {
		if status != 0 {
			writeJSON(w, status, map[string]any{"statusCode": status, "message": "refused"})
			return
		}
		s.mu.Lock()
		s.configs = nil
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var raw json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		s.t.Errorf("config: bad body: %v", err)
	}
	s.checkConfig(raw)
	if status != 0 {
		writeJSON(w, status, map[string]any{"statusCode": status, "message": "refused"})
		return
	}
	s.mu.Lock()
	s.configs = append(s.configs, raw)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) checkConfig(raw json.RawMessage) {
	t := s.t
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Errorf("config: %v", err)
		return
	}
	allowed(t, "config", body, "hash", "version", "checkIntervalSeconds", "plugins", "certificates", "truncated")
	var hash string
	if json.Unmarshal(body["hash"], &hash) != nil || !hashRe.MatchString(hash) {
		t.Errorf("config: hash %s", body["hash"])
	}
	// The hash covers the body without it: the connector sends the hash
	// first, then the summary as it hashed it.
	prefix := []byte(`{"hash":"` + hash + `",`)
	if !bytes.HasPrefix(raw, prefix) {
		t.Errorf("config: body does not start with the hash: %.80s", raw)
	} else if sum := sha256.Sum256(append([]byte("{"), raw[len(prefix):]...)); hex.EncodeToString(sum[:]) != hash {
		t.Errorf("config: hash %s does not match the body", hash)
	}
	var version string
	if json.Unmarshal(body["version"], &version) != nil || !printable(version, 64) || version == "" {
		t.Errorf("config: version %s", body["version"])
	}
	if v, ok := body["checkIntervalSeconds"]; ok && string(v) != "null" {
		var n int
		if json.Unmarshal(v, &n) != nil || n < 1 || n > 604800 {
			t.Errorf("config: checkIntervalSeconds %s", v)
		}
	}
	var truncated bool
	if json.Unmarshal(body["truncated"], &truncated) != nil {
		t.Errorf("config: truncated %s", body["truncated"])
	}

	var plugins []map[string]json.RawMessage
	if err := json.Unmarshal(body["plugins"], &plugins); err != nil || plugins == nil || len(plugins) > 50 {
		t.Errorf("config: plugins: %v (%d)", err, len(plugins))
	}
	for _, p := range plugins {
		allowed(t, "config plugin", p, "name", "version", "source")
		var name, source string
		_ = json.Unmarshal(p["name"], &name)
		_ = json.Unmarshal(p["source"], &source)
		if !pluginNameRe.MatchString(name) || !pluginSources[source] {
			t.Errorf("config: plugin %q source %q", name, source)
		}
		s.nullOrString(p["version"], 64, "plugin version")
	}

	var certs []map[string]json.RawMessage
	if err := json.Unmarshal(body["certificates"], &certs); err != nil || certs == nil || len(certs) > 500 {
		t.Errorf("config: certificates: %v (%d)", err, len(certs))
	}
	for _, c := range certs {
		allowed(t, "config certificate", c, "certificateId", "names", "keyStore", "targets")
		var id int
		if json.Unmarshal(c["certificateId"], &id) != nil || id < 1 {
			t.Errorf("config: certificateId %s", c["certificateId"])
		}
		var names []string
		if err := json.Unmarshal(c["names"], &names); err != nil || names == nil || len(names) > 100 {
			t.Errorf("config: names of %d: %v (%d)", id, err, len(names))
		}
		for _, n := range names {
			if !printable(n, 253) {
				t.Errorf("config: name %q", n)
			}
		}
		var ks map[string]json.RawMessage
		if err := json.Unmarshal(c["keyStore"], &ks); err != nil {
			t.Errorf("config: keyStore of %d: %v", id, err)
		}
		allowed(t, "config key store", ks, "plugin", "keyType", "settings")
		var ksPlugin string
		if json.Unmarshal(ks["plugin"], &ksPlugin) != nil || !pluginNameRe.MatchString(ksPlugin) {
			t.Errorf("config: keyStore.plugin %s", ks["plugin"])
		}
		s.nullOrString(ks["keyType"], 32, "keyType")
		s.checkSettings(ks["settings"])

		var targets []map[string]json.RawMessage
		if err := json.Unmarshal(c["targets"], &targets); err != nil || targets == nil || len(targets) > 50 {
			t.Errorf("config: targets of %d: %v (%d)", id, err, len(targets))
		}
		for _, tg := range targets {
			allowed(t, "config target", tg, "label", "plugin", "implicit", "runsCommand", "verify", "settings")
			var label, plugin string
			var implicit, runs bool
			_ = json.Unmarshal(tg["label"], &label)
			_ = json.Unmarshal(tg["plugin"], &plugin)
			if !labelRe.MatchString(label) || !pluginNameRe.MatchString(plugin) ||
				json.Unmarshal(tg["implicit"], &implicit) != nil || json.Unmarshal(tg["runsCommand"], &runs) != nil {
				t.Errorf("config: target %s", mustJSON(tg))
			}
			if v := tg["verify"]; string(v) != "null" {
				var vf map[string]json.RawMessage
				if err := json.Unmarshal(v, &vf); err != nil {
					t.Errorf("config: verify %s", v)
				}
				allowed(t, "config verify", vf, "host", "port", "skipChainValidation")
				s.nullOrString(vf["host"], 253, "verify.host")
				if p := vf["port"]; string(p) != "null" {
					var n int
					if json.Unmarshal(p, &n) != nil || n < 1 || n > 65535 {
						t.Errorf("config: verify.port %s", p)
					}
				}
				var skip bool
				if json.Unmarshal(vf["skipChainValidation"], &skip) != nil {
					t.Errorf("config: verify.skipChainValidation %s", vf["skipChainValidation"])
				}
			}
			s.checkSettings(tg["settings"])
		}
	}
}

func (s *Server) nullOrString(v json.RawMessage, max int, what string) {
	if string(v) == "null" {
		return
	}
	var str string
	if json.Unmarshal(v, &str) != nil || !printable(str, max) {
		s.t.Errorf("config: %s %s", what, v)
	}
}

func (s *Server) checkSettings(v json.RawMessage) {
	var m map[string]any
	if err := json.Unmarshal(v, &m); err != nil || m == nil || len(m) > 10 {
		s.t.Errorf("config: settings %s", v)
	}
	for k, val := range m {
		if !settingKeyRe.MatchString(k) {
			s.t.Errorf("config: setting key %q", k)
		}
		switch x := val.(type) {
		case string:
			if len(utf16.Encode([]rune(x))) > 256 || strings.ContainsFunc(x, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				s.t.Errorf("config: setting %s = %q", k, x)
			}
		case bool:
		case float64:
			if math.IsInf(x, 0) || math.IsNaN(x) {
				s.t.Errorf("config: setting %s = %v", k, x)
			}
		default:
			s.t.Errorf("config: setting %s has type %T", k, val)
		}
	}
}

func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
