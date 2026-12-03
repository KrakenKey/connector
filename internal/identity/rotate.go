package identity

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/krakenkey/connector/internal/api"
)

// Rotator is the API call rotation uses.
type Rotator interface {
	RotateIdentity(ctx context.Context, req api.RotateRequest) error
}

// ErrRotationUnknown wraps errors after which the connector cannot tell
// whether KrakenKey accepted the new key. Both keys are kept; the next
// token exchange finds out which one KrakenKey has.
var ErrRotationUnknown = errors.New("the outcome of the rotation is unknown; both keys are kept and the next run settles it")

// Rotate replaces the identity key with a new key of alg. The caller holds
// the data directory lock and has settled any earlier unfinished rotation
// (a TokenSource exchange does that).
//
// The current key signs the request. Ed25519 to Ed25519 signs the V1
// message, as before; every other rotation signs the V2 message, which
// names both algorithms, with the current key and with the new key, so
// KrakenKey knows the connector holds the new key.
//
// The new key is written to identity.key.next before KrakenKey is asked,
// and renamed over identity.key only after KrakenKey answers 204. A crash
// in between leaves both keys on disk, and the next token exchange keeps
// whichever KrakenKey accepts. When KrakenKey clearly refuses the rotation
// the new key is removed and the current key stays as it was.
func (s *Store) Rotate(ctx context.Context, client Rotator, id *Identity, alg Algorithm, now time.Time) error {
	if id.next != nil {
		return errors.New("an earlier rotation has not been settled yet")
	}
	current, err := algorithmOf(id.key)
	if err != nil {
		return err
	}
	key, err := generateKey(alg)
	if err != nil {
		return fmt.Errorf("identity: generate key: %w", err)
	}
	req, err := rotateRequest(id, current, key, alg, now)
	if err != nil {
		return err
	}
	if err := s.writeKey(NextKeyFile, key); err != nil {
		return err
	}
	err = client.RotateIdentity(ctx, req)
	var rl *api.RateLimitError
	switch {
	case err == nil:
	case api.IsClientError(err), errors.As(err, &rl):
		// KrakenKey answered and did not rotate.
		if rmErr := s.removeIfExists(NextKeyFile); rmErr != nil {
			return errors.Join(err, rmErr)
		}
		return err
	default:
		id.next = key
		return fmt.Errorf("%w: %w", ErrRotationUnknown, err)
	}

	if err := s.promoteNext(); err != nil {
		id.next = key
		return fmt.Errorf("KrakenKey accepted the new key, but it could not be made current here (the next run retries): %w", err)
	}
	id.key = key
	return nil
}

// rotateRequest builds and signs the rotation from id's current key (of
// algorithm current) to key (of algorithm alg).
func rotateRequest(id *Identity, current Algorithm, key crypto.Signer, alg Algorithm, now time.Time) (api.RotateRequest, error) {
	nonce, err := NewNonce()
	if err != nil {
		return api.RotateRequest{}, err
	}
	newPub, err := EncodePublicKey(key)
	if err != nil {
		return api.RotateRequest{}, err
	}
	ts := Timestamp(now)
	msg := RotateMessageFor(current, alg, id.ConnectorID, newPub, ts, nonce)
	req := api.RotateRequest{
		ConnectorID:  id.ConnectorID,
		NewPublicKey: newPub,
		Timestamp:    ts,
		Nonce:        nonce,
	}
	if req.Signature, err = sign(id.key, msg); err != nil {
		return api.RotateRequest{}, err
	}
	if RotateUsesV2(current, alg) {
		req.NewKeyAlgorithm = string(alg)
		if req.NewKeySignature, err = sign(key, msg); err != nil {
			return api.RotateRequest{}, err
		}
	}
	return req, nil
}
