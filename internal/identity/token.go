package identity

import (
	"context"
	"crypto"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/krakenkey/connector/internal/api"
)

// Exchanger is the API call the token source uses.
type Exchanger interface {
	ConnectorToken(ctx context.Context, req api.ConnectorTokenRequest) (*api.ConnectorToken, error)
}

// RefreshBefore is how long before a short-lived key expires the token
// source gets a new one.
const RefreshBefore = 5 * time.Minute

// minCache is the shortest time a key is reused when its expiry is already
// within RefreshBefore (a clock far off from KrakenKey's).
const minCache = time.Minute

// maxClockOffset is how far this machine's clock may be from KrakenKey's
// before a refused request is put down to the clock. KrakenKey accepts five
// minutes; the margin covers the time a request takes.
const maxClockOffset = 4*time.Minute + 30*time.Second

// TokenSource is an api.KeySource that gets short-lived API keys by
// signing a request with the identity key. A key is kept in memory until
// RefreshBefore its expiry and never written to disk.
//
// A 401 from KrakenKey (revoked connector, unknown key) is remembered:
// every later call returns the same *api.ConnectorAuthError without
// contacting KrakenKey again. A 401 while this machine's clock is too far
// off is an *api.ClockError and is not remembered, since it says nothing
// about the identity: the next call asks again.
//
// If an earlier rotation did not finish, the first exchange works out
// which key KrakenKey has: the current key is tried first, then the
// rotation key. Unless ReadOnly is set, the key that works is kept and the
// other one removed.
//
// # Moving to a better key algorithm
//
// When Rotator is set and ReadOnly is not, the token source moves the
// identity to the best algorithm both sides support (see
// PreferredAlgorithms), which today takes an Ed25519 identity to ECDSA
// P-384. It learns what KrakenKey supports from the first exchange: the
// answer lists the accepted algorithms in keyAlgorithms, and a KrakenKey
// that no longer accepts Ed25519 answers 403 with
// api.CodeKeyAlgorithmNotAllowed. KrakenKey versions without P-384 send no
// list; the identity then stays as it is and a warning is logged.
//
// The move is a rotation (Store.Rotate). It is tried once per token source,
// on its first exchange, before any short-lived key has been handed out,
// so no request in flight holds a key the rotation revokes; and once more
// if KrakenKey later starts refusing the algorithm, since the connector
// can't get keys otherwise.
// If KrakenKey refuses it, the current key and the key already obtained
// keep working. If the outcome is unknown, both keys stay on disk and the
// token source settles at once which one KrakenKey has.
type TokenSource struct {
	API   Exchanger
	Store *Store
	Log   *slog.Logger
	// ReadOnly leaves the identity files alone (for validate, which does
	// not hold the data directory lock).
	ReadOnly bool
	// Rotator, if set, lets the token source move the identity to a better
	// key algorithm (see above). The caller must hold the data directory
	// lock.
	Rotator Rotator
	// Now defaults to time.Now.
	Now func() time.Time

	mu        sync.Mutex
	id        *Identity
	key       string
	expiresAt time.Time
	refreshAt time.Time
	failed    error
	// exchanged is set after the first exchange that reached KrakenKey.
	exchanged bool
	// upgradeTried is set once the first exchange has been looked at for
	// a better algorithm; refusalHandled once a refusal of the current
	// algorithm has been.
	upgradeTried   bool
	refusalHandled bool
	// accepted is what KrakenKey last said it accepts for new keys;
	// acceptedKnown is false until KrakenKey has said anything.
	accepted      []string
	acceptedKnown bool
}

// NewTokenSource returns a token source for id.
func NewTokenSource(client Exchanger, store *Store, id *Identity, log *slog.Logger) *TokenSource {
	return &TokenSource{API: client, Store: store, Log: log, id: id}
}

func (s *TokenSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// APIKey returns a short-lived API key, from memory while it is fresh.
func (s *TokenSource) APIKey(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return "", s.failed
	}
	now := s.now()
	if s.key != "" && now.Before(s.refreshAt) {
		return s.key, nil
	}

	tok, err := s.exchangeSettled(ctx)
	first := !s.exchanged
	if err == nil || api.IsKeyAlgorithmNotAllowed(err) {
		s.exchanged = true
	}
	if target, ok := s.upgradeTarget(first, err); ok {
		tok, err = s.upgrade(ctx, target, tok, err)
	}

	if errors.As(err, new(*api.ClockError)) {
		return "", err
	}
	var authErr *api.ConnectorAuthError
	if errors.As(err, &authErr) {
		s.failed = authErr
		s.key = ""
		return "", authErr
	}
	if err != nil {
		return "", err
	}

	s.key, s.expiresAt = tok.APIKey, tok.ExpiresAt
	s.refreshAt = tok.ExpiresAt.Add(-RefreshBefore)
	if !s.refreshAt.After(now) {
		s.Log.Warn("the short-lived API key expires within minutes by this machine's clock; check the clock",
			"expires_at", tok.ExpiresAt.UTC().Format(time.RFC3339))
		s.refreshAt = now.Add(minCache)
	}
	s.Log.Debug("got a short-lived API key", "connector_id", s.id.ConnectorID,
		"expires_at", tok.ExpiresAt.UTC().Format(time.RFC3339))
	return s.key, nil
}

// ExpiresAt returns the expiry of the key in memory, or zero.
func (s *TokenSource) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// RotationAlgorithm returns the algorithm a rotation should use: the best
// one both this connector and KrakenKey support, as KrakenKey last said.
// It is never worse than the current algorithm. Before KrakenKey has said
// anything, and with KrakenKey versions that only know Ed25519, it is the
// current algorithm, and supported is false.
func (s *TokenSource) RotationAlgorithm() (alg Algorithm, supported bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.id.Algorithm()
	if !s.acceptedKnown {
		return current, false
	}
	if a, ok := PickAlgorithm(s.accepted); ok && rank(a) >= rank(current) {
		return a, true
	}
	return current, false
}

// exchangeSettled exchanges the current key, settling an unfinished
// rotation on the way.
func (s *TokenSource) exchangeSettled(ctx context.Context) (*api.ConnectorToken, error) {
	tok, err := s.exchange(ctx, s.id.key)
	if s.id.next == nil {
		return tok, err
	}
	switch {
	case err == nil:
		s.resolveRotation(false)
		return tok, nil
	case api.IsKeyAlgorithmNotAllowed(err):
		// KrakenKey checks the algorithm only after the signature, so it
		// still has the current key: the rotation did not reach it.
		s.resolveRotation(false)
		return nil, err
	case errors.As(err, new(*api.ConnectorAuthError)):
		tok, nextErr := s.exchange(ctx, s.id.next)
		if nextErr == nil {
			s.resolveRotation(true)
			return tok, nil
		}
		if !errors.As(nextErr, new(*api.ConnectorAuthError)) {
			return nil, nextErr
		}
	}
	return nil, err
}

func (s *TokenSource) exchange(ctx context.Context, key crypto.Signer) (*api.ConnectorToken, error) {
	alg, err := algorithmOf(key)
	if err != nil {
		return nil, err
	}
	nonce, err := NewNonce()
	if err != nil {
		return nil, err
	}
	ts := Timestamp(s.now())
	sig, err := sign(key, TokenMessageFor(alg, s.id.ConnectorID, ts, nonce))
	if err != nil {
		return nil, err
	}
	tok, err := s.API.ConnectorToken(ctx, api.ConnectorTokenRequest{
		ConnectorID: s.id.ConnectorID,
		Timestamp:   ts,
		Nonce:       nonce,
		Signature:   sig,
	})
	var apiErr *api.APIError
	var authErr *api.ConnectorAuthError
	switch {
	case errors.As(err, &authErr) && !authErr.ServerTime.IsZero():
		if offset := s.now().Sub(authErr.ServerTime); offset.Abs() > maxClockOffset {
			return nil, &api.ClockError{Offset: offset, Err: authErr}
		}
	case err == nil:
		s.accepted, s.acceptedKnown = tok.KeyAlgorithms, tok.KeyAlgorithms != nil
	case api.IsKeyAlgorithmNotAllowed(err) && errors.As(err, &apiErr):
		s.accepted, s.acceptedKnown = apiErr.KeyAlgorithms, true
	}
	return tok, err
}

// upgradeTarget says whether to move the key now, and to what: on the
// first exchange that worked, if KrakenKey lists a better algorithm, and on
// a refusal of the current algorithm (once each). It logs, once, why an
// Ed25519 identity stays as it is.
func (s *TokenSource) upgradeTarget(first bool, err error) (Algorithm, bool) {
	refused := api.IsKeyAlgorithmNotAllowed(err)
	switch {
	case refused && !s.refusalHandled:
		s.refusalHandled = true
	case !refused && err == nil && first && !s.upgradeTried:
	default:
		return "", false
	}
	s.upgradeTried = true
	current := s.id.Algorithm()
	if !s.acceptedKnown {
		if current == Ed25519 {
			s.Log.Warn("this KrakenKey does not support ECDSA P-384 connector keys yet; keeping the Ed25519 identity key " +
				"(the connector moves to P-384 by itself once KrakenKey supports it)")
		}
		return "", false
	}
	target, ok := PickAlgorithm(s.accepted)
	if !ok && refused {
		// The refusal should list what is accepted; if not, use the default.
		target, ok = DefaultAlgorithm, true
	}
	if !ok || target == current || rank(target) < rank(current) {
		return "", false
	}
	if s.ReadOnly || s.Rotator == nil {
		if s.ReadOnly {
			s.Log.Warn("the identity key is "+current.Name()+"; the next run moves it to "+target.Name(),
				"connector_id", s.id.ConnectorID)
		}
		return "", false
	}
	return target, true
}

// rank orders algorithms by PreferredAlgorithms: higher is better.
func rank(a Algorithm) int {
	for i, p := range PreferredAlgorithms {
		if p == a {
			return len(PreferredAlgorithms) - i
		}
	}
	return 0
}

// upgrade rotates the identity to target. tok and err are the result of
// the exchange that led here; they are returned when the rotation is
// refused, since the current key is then unchanged.
func (s *TokenSource) upgrade(ctx context.Context, target Algorithm, tok *api.ConnectorToken, err error) (*api.ConnectorToken, error) {
	from := s.id.Algorithm()
	s.Log.Info("moving the identity key to "+target.Name(), "connector_id", s.id.ConnectorID, "from", from.Name())
	rotErr := s.Store.Rotate(ctx, s.Rotator, s.id, target, s.now())
	switch {
	case rotErr == nil:
		s.Log.Info("moved the identity key to "+target.Name()+"; keys issued under the old key were revoked",
			"connector_id", s.id.ConnectorID)
		// The key from the exchange above was revoked with the old key.
		return s.exchange(ctx, s.id.key)
	case s.id.next != nil:
		// KrakenKey may or may not have the new key (or has it and the
		// rename failed): find out now, so no revoked key is used.
		s.Log.Warn("the identity key rotation did not finish; settling which key KrakenKey has", "error", rotErr)
		return s.exchangeSettled(ctx)
	default:
		s.Log.Warn("could not move the identity key to "+target.Name()+"; keeping the "+from.Name()+" key",
			"connector_id", s.id.ConnectorID, "error", rotErr)
		return tok, err
	}
}

// resolveRotation settles an unfinished rotation: nextWorks says whether
// KrakenKey accepted the rotation key.
func (s *TokenSource) resolveRotation(nextWorks bool) {
	if nextWorks {
		s.id.key, s.id.next = s.id.next, nil
		if s.ReadOnly {
			s.Log.Warn("an identity rotation finished on KrakenKey's side but not here; the next run or rotate-identity completes it")
			return
		}
		if err := s.Store.promoteNext(); err != nil {
			s.Log.Error("KrakenKey has the new identity key, but it could not be made current here", "error", err)
			return
		}
		s.Log.Info("finished an interrupted identity rotation; KrakenKey has the new key")
		return
	}
	s.id.next = nil
	if s.ReadOnly {
		s.Log.Warn("an identity rotation did not reach KrakenKey; the next run or rotate-identity cleans it up")
		return
	}
	if err := s.Store.removeIfExists(NextKeyFile); err != nil {
		s.Log.Warn("could not remove the key of an unfinished rotation", "error", err)
		return
	}
	s.Log.Info("removed the key of an identity rotation that did not reach KrakenKey; the current key is still valid")
}
