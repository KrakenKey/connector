package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krakenkey/connector/internal/api"
	"github.com/krakenkey/connector/internal/fakekk"
)

// p384SPKIPrefix is the base64 of the fixed DER header of an uncompressed
// P-384 SubjectPublicKeyInfo; every encoded P-384 public key starts with it.
const p384SPKIPrefix = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE"

// logBuffer is a concurrency-safe log sink for checking warnings.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func capturingLog() (*slog.Logger, *logBuffer) {
	b := &logBuffer{}
	return slog.New(slog.NewTextHandler(b, nil)), b
}

// keyFileAlgorithm parses a key file the way an outside tool would and
// returns its algorithm.
func keyFileAlgorithm(t *testing.T, store *Store, name string) Algorithm {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(store.Dir(), name))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("%s is not a PKCS#8 PEM key", name)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return Ed25519
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P384() {
			return ECDSAP384
		}
	}
	t.Fatalf("%s holds a %T", name, k)
	return ""
}

func TestEnrollDefaultsToP384(t *testing.T) {
	srv := fakekk.New(t)
	store, id := enroll(t, srv, t.TempDir())
	if id.Algorithm() != ECDSAP384 {
		t.Fatalf("new identity is %s", id.Algorithm())
	}
	c := srv.Connector(id.ConnectorID)
	if c.KeyAlgorithm != fakekk.AlgECDSAP384 || !c.PublicKey.Equal(id.key.Public()) {
		t.Fatalf("server holds %s %T", c.KeyAlgorithm, c.PublicKey)
	}
	if got := keyFileAlgorithm(t, store, KeyFile); got != ECDSAP384 {
		t.Errorf("key file holds %s", got)
	}
	checkMode(t, filepath.Join(store.Dir(), KeyFile), 0o600)
	pub := id.PublicKey()
	raw, err := base64.StdEncoding.DecodeString(pub)
	if !strings.HasPrefix(pub, p384SPKIPrefix) || err != nil || len(raw) != 120 {
		t.Errorf("P-384 public key encoding %q (%d bytes)", pub, len(raw))
	}

	loaded, err := store.Load()
	if err != nil || loaded.Algorithm() != ECDSAP384 || !sameKey(loaded.key, id.key) {
		t.Fatalf("Load: %v %v", loaded, err)
	}
	ts := NewTokenSource(newClient(srv), store, loaded, quietLog())
	if _, err := ts.APIKey(context.Background()); err != nil {
		t.Fatalf("P-384 token exchange: %v", err)
	}
	if alg, ok := ts.RotationAlgorithm(); alg != ECDSAP384 || !ok {
		t.Errorf("RotationAlgorithm = %s %v", alg, ok)
	}
}

func TestEnrollEd25519StillWorks(t *testing.T) {
	srv := fakekk.New(t)
	store, id := enrollAlg(t, srv, t.TempDir(), Ed25519)
	if id.Algorithm() != Ed25519 || srv.Connector(id.ConnectorID).KeyAlgorithm != fakekk.AlgEd25519 {
		t.Fatalf("identity %s, server %s", id.Algorithm(), srv.Connector(id.ConnectorID).KeyAlgorithm)
	}
	if got := keyFileAlgorithm(t, store, KeyFile); got != Ed25519 {
		t.Errorf("key file holds %s", got)
	}
	if _, err := NewTokenSource(newClient(srv), store, id, quietLog()).APIKey(context.Background()); err != nil {
		t.Fatalf("Ed25519 token exchange: %v", err)
	}
}

func TestEnrollFallsBackOnOlderKrakenKey(t *testing.T) {
	srv := fakekk.New(t)
	srv.Legacy = true
	srv.AddEnrollmentToken(enrollToken, "edge-1")
	store := NewStore(t.TempDir())
	res, err := store.Enroll(context.Background(), newClient(srv), EnrollOptions{
		Token: enrollToken, Version: "test", OS: "linux", Arch: "amd64", Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("Enroll against a KrakenKey without P-384: %v", err)
	}
	if !res.FellBack || res.Identity.Algorithm() != Ed25519 {
		t.Fatalf("FellBack %v, algorithm %s", res.FellBack, res.Identity.Algorithm())
	}
	if n := len(srv.Requests()); n != 2 {
		t.Errorf("%d requests, want 2 (P-384, then Ed25519 with the same token)", n)
	}
	entries, _ := os.ReadDir(store.Dir())
	if len(entries) != 2 {
		t.Errorf("identity dir holds %v, want the key and connector.json only", entries)
	}

	// The connector keeps working on Ed25519 and says so once.
	log, logs := capturingLog()
	ts := NewTokenSource(newClient(srv), store, res.Identity, log)
	ts.Rotator = newClient(srv)
	for range 2 {
		if _, err := ts.APIKey(context.Background()); err != nil {
			t.Fatalf("token exchange: %v", err)
		}
		ts.mu.Lock()
		ts.key = "" // force another exchange
		ts.mu.Unlock()
	}
	if srv.RotateCalls() != 0 {
		t.Error("rotated against a KrakenKey that only knows Ed25519")
	}
	if n := strings.Count(logs.String(), "does not support ECDSA P-384"); n != 1 {
		t.Errorf("warned %d times, want once:\n%s", n, logs)
	}
	if alg, ok := ts.RotationAlgorithm(); alg != Ed25519 || ok {
		t.Errorf("RotationAlgorithm = %s %v", alg, ok)
	}
	// A plain Ed25519 rotation still works there.
	if err := store.Rotate(context.Background(), newClient(srv), res.Identity, Ed25519, time.Now()); err != nil {
		t.Fatalf("Ed25519 rotation on an older KrakenKey: %v", err)
	}
}

func TestEnrollFallbackNeedsTheOldValidationError(t *testing.T) {
	// Other 400s are not mistaken for an older KrakenKey.
	for _, msg := range []string{
		`"publicKey must be the base64 of an Ed25519 or ECDSA P-384 public key"`,
		`["version must be printable ASCII"]`,
	} {
		err := &api.APIError{StatusCode: 400, RawMessage: []byte(msg)}
		if api.IsUnsupportedKeyAlgorithm(err) {
			t.Errorf("%s taken for an older KrakenKey", msg)
		}
	}
	old := &api.APIError{StatusCode: 400, RawMessage: []byte(`["publicKey must be the base64 of a 32-byte Ed25519 public key"]`)}
	if !api.IsUnsupportedKeyAlgorithm(old) {
		t.Error("the older KrakenKey's answer not recognized")
	}
	if api.IsUnsupportedKeyAlgorithm(&api.APIError{StatusCode: 401, RawMessage: old.RawMessage}) {
		t.Error("a 401 taken for an older KrakenKey")
	}
}

func TestEnrollPolicyRefusesEd25519(t *testing.T) {
	srv := fakekk.New(t)
	srv.NoEd25519 = true
	srv.AddEnrollmentToken(enrollToken, "edge-1")
	store := NewStore(t.TempDir())
	opts := EnrollOptions{Token: enrollToken, Version: "test", OS: "linux", Arch: "amd64", Now: time.Now(), Algorithm: Ed25519}
	_, err := store.Enroll(context.Background(), newClient(srv), opts)
	if !api.IsKeyAlgorithmNotAllowed(err) {
		t.Fatalf("Ed25519 enrollment with Ed25519 not allowed: %v", err)
	}
	if id, _ := store.Load(); id != nil {
		t.Fatal("a refused enrollment left an identity")
	}
	// The token was not spent.
	opts.Algorithm = ""
	res, err := store.Enroll(context.Background(), newClient(srv), opts)
	if err != nil || res.Identity.Algorithm() != ECDSAP384 {
		t.Fatalf("P-384 enrollment with the same token: %v", err)
	}
}

// upgradeSource returns a token source for an Ed25519 identity that may
// move it to a better algorithm.
func upgradeSource(t *testing.T, srv *fakekk.Server) (*Store, *Identity, *TokenSource, *logBuffer) {
	t.Helper()
	store, id := enrollAlg(t, srv, t.TempDir(), Ed25519)
	log, logs := capturingLog()
	ts := NewTokenSource(newClient(srv), store, id, log)
	ts.Rotator = newClient(srv)
	return store, id, ts, logs
}

func TestTokenSourceMovesEd25519ToP384(t *testing.T) {
	srv := fakekk.New(t)
	store, id, ts, _ := upgradeSource(t, srv)
	oldKey := id.key

	key, err := ts.APIKey(context.Background())
	if err != nil {
		t.Fatalf("APIKey: %v", err)
	}
	if srv.RotateCalls() != 1 || id.Algorithm() != ECDSAP384 {
		t.Fatalf("%d rotations, identity %s", srv.RotateCalls(), id.Algorithm())
	}
	c := srv.Connector(id.ConnectorID)
	if c.KeyAlgorithm != fakekk.AlgECDSAP384 || !c.PublicKey.Equal(id.key.Public()) {
		t.Fatalf("server holds %s", c.KeyAlgorithm)
	}
	// The key handed out was issued after the rotation, so it is live.
	if srv.LiveKeys(id.ConnectorID) != 1 {
		t.Errorf("%d live keys, want 1", srv.LiveKeys(id.ConnectorID))
	}
	if !live(srv, id.ConnectorID, key) {
		t.Error("the key handed out was revoked by the rotation")
	}

	// Persisted: the key file holds the P-384 key, privately, and nothing
	// else is left behind.
	if got := keyFileAlgorithm(t, store, KeyFile); got != ECDSAP384 {
		t.Errorf("key file holds %s", got)
	}
	checkMode(t, store.Dir(), 0o700)
	checkMode(t, filepath.Join(store.Dir(), KeyFile), 0o600)
	entries, _ := os.ReadDir(store.Dir())
	if len(entries) != 2 {
		t.Errorf("identity dir holds %v", entries)
	}
	loaded, err := store.Load()
	if err != nil || loaded.RotationPending() || !sameKey(loaded.key, id.key) {
		t.Fatalf("after the move: %v pending %v", err, loaded.RotationPending())
	}

	// A restart uses the P-384 key and does not rotate again.
	ts2 := NewTokenSource(newClient(srv), store, loaded, quietLog())
	ts2.Rotator = newClient(srv)
	if _, err := ts2.APIKey(context.Background()); err != nil || srv.RotateCalls() != 1 {
		t.Fatalf("after restart: %v, %d rotations", err, srv.RotateCalls())
	}
	// The old Ed25519 key no longer gets tokens.
	old := &Identity{Meta: id.Meta, key: oldKey}
	if _, err := NewTokenSource(newClient(srv), store, old, quietLog()).APIKey(context.Background()); !errors.As(err, new(*api.ConnectorAuthError)) {
		t.Errorf("old Ed25519 key still accepted: %v", err)
	}
}

func TestTokenSourceMoveRefusedKeepsIdentity(t *testing.T) {
	for _, status := range []int{400, 403, 409} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := fakekk.New(t)
			store, id, ts, logs := upgradeSource(t, srv)
			oldKey := id.key
			srv.RotateStatus = status

			key, err := ts.APIKey(context.Background())
			if err != nil {
				t.Fatalf("a refused move broke the token source: %v", err)
			}
			if !live(srv, id.ConnectorID, key) {
				t.Error("the key handed out does not work")
			}
			if !sameKey(id.key, oldKey) || id.RotationPending() {
				t.Fatal("the identity changed in memory")
			}
			loaded, _ := store.Load()
			if !sameKey(loaded.key, oldKey) || loaded.RotationPending() {
				t.Fatal("a refused move changed the identity files")
			}
			if !strings.Contains(logs.String(), "could not move the identity key") {
				t.Errorf("no warning:\n%s", logs)
			}
			// It is not retried on every refresh.
			ts.mu.Lock()
			ts.key = ""
			ts.mu.Unlock()
			if _, err := ts.APIKey(context.Background()); err != nil || srv.RotateCalls() != 1 {
				t.Errorf("refresh: %v, %d rotations", err, srv.RotateCalls())
			}
		})
	}
}

func TestTokenSourceMoveWithLostAnswer(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		t.Run(fmt.Sprintf("delivered=%v", delivered), func(t *testing.T) {
			srv := fakekk.New(t)
			store, id, ts, _ := upgradeSource(t, srv)
			oldKey := id.key
			ts.Rotator = lostAnswer{newClient(srv), delivered}

			key, err := ts.APIKey(context.Background())
			if err != nil {
				t.Fatalf("APIKey after a rotation with a lost answer: %v", err)
			}
			want := ECDSAP384
			if !delivered {
				want = Ed25519
			}
			if id.Algorithm() != want || id.RotationPending() {
				t.Fatalf("settled on %s (pending %v), want %s", id.Algorithm(), id.RotationPending(), want)
			}
			if !delivered && !sameKey(id.key, oldKey) {
				t.Fatal("the old key was replaced although KrakenKey never got the new one")
			}
			if !srv.Connector(id.ConnectorID).PublicKey.Equal(id.key.Public()) {
				t.Fatal("server and connector disagree")
			}
			if !live(srv, id.ConnectorID, key) {
				t.Error("the key handed out was revoked")
			}
			loaded, err := store.Load()
			if err != nil || loaded.RotationPending() || loaded.Algorithm() != want {
				t.Fatalf("on disk: %v pending %v %s", err, loaded.RotationPending(), loaded.Algorithm())
			}
			checkMode(t, filepath.Join(store.Dir(), KeyFile), 0o600)
		})
	}
}

func TestTokenSourceReadOnlyDoesNotMove(t *testing.T) {
	srv := fakekk.New(t)
	store, id, ts, logs := upgradeSource(t, srv)
	ts.ReadOnly = true
	if _, err := ts.APIKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if srv.RotateCalls() != 0 || id.Algorithm() != Ed25519 || keyFileAlgorithm(t, store, KeyFile) != Ed25519 {
		t.Fatal("a read-only token source rotated the key")
	}
	if !strings.Contains(logs.String(), "the next run moves it to ECDSA P-384") {
		t.Errorf("no notice:\n%s", logs)
	}
}

func TestTokenSourceWithoutRotatorDoesNotMove(t *testing.T) {
	srv := fakekk.New(t)
	_, id := enrollAlg(t, srv, t.TempDir(), Ed25519)
	ts := NewTokenSource(newClient(srv), NewStore(t.TempDir()), id, quietLog())
	if _, err := ts.APIKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if srv.RotateCalls() != 0 {
		t.Fatal("rotated without a Rotator")
	}
	if alg, ok := ts.RotationAlgorithm(); alg != ECDSAP384 || !ok {
		t.Errorf("RotationAlgorithm = %s %v", alg, ok)
	}
}

func TestPolicyRefusalMovesToP384(t *testing.T) {
	srv := fakekk.New(t)
	store, id, ts, _ := upgradeSource(t, srv)
	srv.NoEd25519 = true

	if _, err := ts.APIKey(context.Background()); err != nil {
		t.Fatalf("APIKey with Ed25519 no longer allowed: %v", err)
	}
	if id.Algorithm() != ECDSAP384 || keyFileAlgorithm(t, store, KeyFile) != ECDSAP384 {
		t.Fatalf("identity is %s", id.Algorithm())
	}
	// Two token exchanges (refused, then with the new key) and a rotation.
	if srv.TokenCalls() != 2 || srv.RotateCalls() != 1 {
		t.Errorf("%d exchanges, %d rotations", srv.TokenCalls(), srv.RotateCalls())
	}
}

func TestPolicyRefusalWithoutRotator(t *testing.T) {
	srv := fakekk.New(t)
	store, id := enrollAlg(t, srv, t.TempDir(), Ed25519)
	srv.NoEd25519 = true
	ts := NewTokenSource(newClient(srv), store, id, quietLog())
	_, err := ts.APIKey(context.Background())
	if !api.IsKeyAlgorithmNotAllowed(err) {
		t.Fatalf("APIKey: %v", err)
	}
	if errors.As(err, new(*api.ConnectorAuthError)) {
		t.Error("a policy refusal is treated as a lost identity")
	}
	// What rotate-identity does next: rotate to what KrakenKey accepts.
	alg, ok := ts.RotationAlgorithm()
	if alg != ECDSAP384 || !ok {
		t.Fatalf("RotationAlgorithm = %s %v", alg, ok)
	}
	// An Ed25519 to Ed25519 rotation is refused by the policy ...
	if err := store.Rotate(context.Background(), newClient(srv), id, Ed25519, time.Now()); !api.IsKeyAlgorithmNotAllowed(err) {
		t.Fatalf("Ed25519 rotation with Ed25519 not allowed: %v", err)
	}
	if id.Algorithm() != Ed25519 || id.RotationPending() {
		t.Fatal("refused rotation changed the identity")
	}
	// ... but moving to P-384 is allowed.
	if err := store.Rotate(context.Background(), newClient(srv), id, alg, time.Now()); err != nil {
		t.Fatalf("Ed25519 to P-384 with Ed25519 not allowed: %v", err)
	}
	if _, err := NewTokenSource(newClient(srv), store, id, quietLog()).APIKey(context.Background()); err != nil {
		t.Fatalf("token exchange after the move: %v", err)
	}
}

func TestRotateP384ToEd25519IsRefused(t *testing.T) {
	srv := fakekk.New(t)
	store, id := enroll(t, srv, t.TempDir())
	oldKey := id.key
	err := store.Rotate(context.Background(), newClient(srv), id, Ed25519, time.Now())
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 {
		t.Fatalf("P-384 to Ed25519: %v", err)
	}
	loaded, _ := store.Load()
	if !sameKey(loaded.key, oldKey) || loaded.RotationPending() || srv.Connector(id.ConnectorID).KeyAlgorithm != fakekk.AlgECDSAP384 {
		t.Fatal("a refused downgrade changed the identity")
	}
}

// tokenRequest builds a token request signed by key over msg.
func tokenRequest(t *testing.T, connectorID string, key crypto.Signer, msg func(ts, nonce string) []byte) api.ConnectorTokenRequest {
	t.Helper()
	nonce, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	ts := Timestamp(time.Now())
	sig, err := sign(key, msg(ts, nonce))
	if err != nil {
		t.Fatal(err)
	}
	return api.ConnectorTokenRequest{ConnectorID: connectorID, Timestamp: ts, Nonce: nonce, Signature: sig}
}

// live reports whether KrakenKey accepts key as one of the connector's.
func live(srv *fakekk.Server, connectorID, key string) bool {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+key)
	return srv.Authorized(r) == connectorID
}

func TestCrossAlgorithmSignaturesAreRejected(t *testing.T) {
	ctx := context.Background()
	p384, err := generateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := generateKey(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("P-384 signature for an Ed25519 connector", func(t *testing.T) {
		srv := fakekk.New(t)
		_, id := enrollAlg(t, srv, t.TempDir(), Ed25519)
		// Its own Ed25519 key over the V2 message, and a P-384 key over
		// either message: KrakenKey verifies with the stored algorithm only.
		attempts := []struct {
			name string
			key  crypto.Signer
			msg  func(ts, n string) []byte
		}{
			{"own key, V2 message", id.key, func(ts, n string) []byte { return TokenMessageFor(ECDSAP384, id.ConnectorID, ts, n) }},
			{"P-384 key, V2 message", p384, func(ts, n string) []byte { return TokenMessageFor(ECDSAP384, id.ConnectorID, ts, n) }},
			{"P-384 key, V1 message", p384, func(ts, n string) []byte { return TokenMessage(id.ConnectorID, ts, n) }},
		}
		for _, a := range attempts {
			req := tokenRequest(t, id.ConnectorID, a.key, a.msg)
			if _, err := newClient(srv).ConnectorToken(ctx, req); !errors.As(err, new(*api.ConnectorAuthError)) {
				t.Errorf("%s: %v", a.name, err)
			}
		}
	})

	t.Run("Ed25519 signature for a P-384 connector", func(t *testing.T) {
		srv := fakekk.New(t)
		_, id := enroll(t, srv, t.TempDir())
		attempts := []struct {
			name string
			key  crypto.Signer
			msg  func(ts, n string) []byte
		}{
			{"own key, V1 message", id.key, func(ts, n string) []byte { return TokenMessage(id.ConnectorID, ts, n) }},
			{"own key, V2 message naming ed25519", id.key, func(ts, n string) []byte {
				return []byte(strings.Join([]string{TokenMessageV2, string(Ed25519), id.ConnectorID, ts, n}, "\n"))
			}},
			{"Ed25519 key, V1 message", ed, func(ts, n string) []byte { return TokenMessage(id.ConnectorID, ts, n) }},
			{"Ed25519 key, V2 message", ed, func(ts, n string) []byte { return TokenMessageFor(ECDSAP384, id.ConnectorID, ts, n) }},
		}
		for _, a := range attempts {
			req := tokenRequest(t, id.ConnectorID, a.key, a.msg)
			if _, err := newClient(srv).ConnectorToken(ctx, req); !errors.As(err, new(*api.ConnectorAuthError)) {
				t.Errorf("%s: %v", a.name, err)
			}
		}
		// The right message with the right key works.
		req := tokenRequest(t, id.ConnectorID, id.key, func(ts, n string) []byte { return TokenMessageFor(ECDSAP384, id.ConnectorID, ts, n) })
		if _, err := newClient(srv).ConnectorToken(ctx, req); err != nil {
			t.Errorf("valid P-384 request: %v", err)
		}
	})
}

func TestP384ReplayNonceAndTimestamp(t *testing.T) {
	ctx := context.Background()
	srv := fakekk.New(t)
	_, id := enroll(t, srv, t.TempDir())
	msg := func(ts, n string) []byte { return TokenMessageFor(ECDSAP384, id.ConnectorID, ts, n) }

	req := tokenRequest(t, id.ConnectorID, id.key, msg)
	if _, err := newClient(srv).ConnectorToken(ctx, req); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := newClient(srv).ConnectorToken(ctx, req); !errors.As(err, new(*api.ConnectorAuthError)) {
		t.Errorf("replayed P-384 request: %v", err)
	}

	// A fresh nonce with the old signature is a bad signature.
	again := req
	again.Nonce, _ = NewNonce()
	if _, err := newClient(srv).ConnectorToken(ctx, again); !errors.As(err, new(*api.ConnectorAuthError)) {
		t.Errorf("signature reused with a new nonce: %v", err)
	}

	// Signed for a time more than five minutes off.
	for _, off := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		nonce, _ := NewNonce()
		ts := Timestamp(time.Now().Add(off))
		sig, err := sign(id.key, msg(ts, nonce))
		if err != nil {
			t.Fatal(err)
		}
		r := api.ConnectorTokenRequest{ConnectorID: id.ConnectorID, Timestamp: ts, Nonce: nonce, Signature: sig}
		if _, err := newClient(srv).ConnectorToken(ctx, r); !errors.As(err, new(*api.ConnectorAuthError)) {
			t.Errorf("timestamp %s off: %v", off, err)
		}
	}

	// A rotation can't be replayed either.
	newKey, _ := generateKey(ECDSAP384)
	rot, err := rotateRequest(id, ECDSAP384, newKey, ECDSAP384, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := newClient(srv).RotateIdentity(ctx, rot); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if err := newClient(srv).RotateIdentity(ctx, rot); !errors.As(err, new(*api.ConnectorAuthError)) {
		t.Errorf("replayed rotation: %v", err)
	}
}

func TestRotateV2NeedsTheNewKeysSignature(t *testing.T) {
	ctx := context.Background()
	for _, from := range []Algorithm{Ed25519, ECDSAP384} {
		t.Run(string(from), func(t *testing.T) {
			srv := fakekk.New(t)
			_, id := enrollAlg(t, srv, t.TempDir(), from)
			newKey, _ := generateKey(ECDSAP384)
			other, _ := generateKey(ECDSAP384)

			valid, err := rotateRequest(id, from, newKey, ECDSAP384, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if valid.NewKeyAlgorithm != string(ECDSAP384) || valid.NewKeySignature == "" {
				t.Fatalf("V2 request %+v", valid)
			}
			msg := RotateMessageFor(from, ECDSAP384, id.ConnectorID, valid.NewPublicKey, valid.Timestamp, valid.Nonce)
			otherSig, _ := sign(other, msg)
			for name, mutate := range map[string]func(r *api.RotateRequest){
				"no new key signature":          func(r *api.RotateRequest) { r.NewKeySignature = "" },
				"new key signed by another key": func(r *api.RotateRequest) { r.NewKeySignature = otherSig },
				"current signature swapped in":  func(r *api.RotateRequest) { r.NewKeySignature = r.Signature },
			} {
				r := valid
				r.Nonce, _ = NewNonce() // a fresh nonce, so only the change is tested
				r.Signature, _ = sign(id.key, RotateMessageFor(from, ECDSAP384, id.ConnectorID, r.NewPublicKey, r.Timestamp, r.Nonce))
				r.NewKeySignature, _ = sign(newKey, RotateMessageFor(from, ECDSAP384, id.ConnectorID, r.NewPublicKey, r.Timestamp, r.Nonce))
				mutate(&r)
				err := newClient(srv).RotateIdentity(ctx, r)
				if err == nil {
					t.Errorf("%s: accepted", name)
				}
				if !srv.Connector(id.ConnectorID).PublicKey.Equal(id.key.Public()) {
					t.Fatalf("%s: rotated", name)
				}
			}
			if err := newClient(srv).RotateIdentity(ctx, valid); err != nil {
				t.Fatalf("valid rotation: %v", err)
			}
		})
	}
}

func TestV2Messages(t *testing.T) {
	if got := string(TokenMessageFor(ECDSAP384, "c1", "2026-10-10T14:00:00Z", "abc")); got != "KRAKENKEY-CONNECTOR-TOKEN-V2\necdsa-p384\nc1\n2026-10-10T14:00:00Z\nabc" {
		t.Errorf("P-384 token message %q", got)
	}
	if got := string(TokenMessageFor(Ed25519, "c1", "2026-10-10T14:00:00Z", "abc")); got != "KRAKENKEY-CONNECTOR-TOKEN-V1\nc1\n2026-10-10T14:00:00Z\nabc" {
		t.Errorf("Ed25519 token message %q", got)
	}
	if got := string(RotateMessageFor(Ed25519, ECDSAP384, "c1", "PUB=", "2026-10-10T14:00:00Z", "abc")); got != "KRAKENKEY-CONNECTOR-ROTATE-V2\ned25519\necdsa-p384\nc1\nPUB=\n2026-10-10T14:00:00Z\nabc" {
		t.Errorf("Ed25519 to P-384 rotate message %q", got)
	}
	if got := string(RotateMessageFor(ECDSAP384, ECDSAP384, "c1", "PUB=", "2026-10-10T14:00:00Z", "abc")); got != "KRAKENKEY-CONNECTOR-ROTATE-V2\necdsa-p384\necdsa-p384\nc1\nPUB=\n2026-10-10T14:00:00Z\nabc" {
		t.Errorf("P-384 rotate message %q", got)
	}
	if got := string(RotateMessageFor(Ed25519, Ed25519, "c1", "PUB=", "2026-10-10T14:00:00Z", "abc")); got != "KRAKENKEY-CONNECTOR-ROTATE-V1\nc1\nPUB=\n2026-10-10T14:00:00Z\nabc" {
		t.Errorf("Ed25519 rotate message %q", got)
	}
}

func TestP384SignatureFormat(t *testing.T) {
	key, err := generateKey(ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	msg := TokenMessageFor(ECDSAP384, "c1", "2026-10-10T14:00:00Z", "abc")
	b64, err := sign(key, msg)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != b64 {
		t.Fatalf("not standard padded base64: %q", b64)
	}
	// ASN.1 DER over SHA-384 of the message, verifiable by any library.
	digest := sha512.Sum384(msg)
	if sig[0] != 0x30 || !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("not an ASN.1 DER ECDSA signature over SHA-384")
	}
	pub, err := EncodePublicKey(key)
	if err != nil || !strings.HasPrefix(pub, p384SPKIPrefix) {
		t.Fatalf("public key %q %v", pub, err)
	}
	der, _ := base64.StdEncoding.DecodeString(pub)
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil || !parsed.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatalf("SPKI does not round-trip: %v", err)
	}
}

func TestPickAlgorithm(t *testing.T) {
	for _, c := range []struct {
		accepted []string
		want     Algorithm
		ok       bool
	}{
		{[]string{"ecdsa-p384", "ed25519"}, ECDSAP384, true},
		{[]string{"ed25519", "ecdsa-p384"}, ECDSAP384, true},
		{[]string{"ed25519"}, Ed25519, true},
		{[]string{"ml-dsa-65", "ecdsa-p384"}, ECDSAP384, true},
		{[]string{"ml-dsa-65"}, "", false},
		{nil, "", false},
	} {
		got, ok := PickAlgorithm(c.accepted)
		if got != c.want || ok != c.ok {
			t.Errorf("PickAlgorithm(%v) = %s %v", c.accepted, got, ok)
		}
	}
}
