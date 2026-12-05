package identity

import (
	"context"
	"crypto"
	"fmt"
	"os"
	"time"

	"github.com/krakenkey/connector/internal/api"
	"github.com/krakenkey/connector/internal/securefs"
)

// Enroller is the API call enrollment uses.
type Enroller interface {
	Enroll(ctx context.Context, req api.EnrollRequest) (*api.EnrollResponse, error)
}

// EnrollOptions are the inputs to Enroll.
type EnrollOptions struct {
	// Token is the one-time enrollment token from the dashboard.
	Token string
	// Version, OS and Arch describe this connector to KrakenKey.
	Version, OS, Arch string
	// APIURL is recorded in connector.json, so a later change of
	// krakenkey.api_url can be pointed out.
	APIURL string
	// Force enrolls even if an identity exists. The old files are kept
	// with a .bak-<time> suffix.
	Force bool
	// Algorithm of the new key; DefaultAlgorithm when empty.
	Algorithm Algorithm
	Now       time.Time
}

// EnrollResult says what Enroll did.
type EnrollResult struct {
	Identity *Identity
	// Backups are the old identity files kept by a forced enrollment.
	Backups []string
	// FellBack is set when KrakenKey does not support the algorithm asked
	// for and the connector enrolled with Ed25519 instead.
	FellBack bool
}

// Enroll creates an identity key, registers its public key with KrakenKey
// using the enrollment token, and stores the key and the connector id. The
// caller holds the data directory lock.
//
// The new key is written to disk before KrakenKey is called, so a full or
// read-only disk is found before the single-use token is spent. The old
// identity, if any, stays in place until KrakenKey has accepted the new one.
//
// A KrakenKey version that only knows Ed25519 refuses another key with a
// 400 before it looks at the token (see api.IsUnsupportedKeyAlgorithm).
// Enroll then enrolls with an Ed25519 key and the same token, and sets
// EnrollResult.FellBack; the connector moves to the better key by itself
// once KrakenKey supports it.
func (s *Store) Enroll(ctx context.Context, client Enroller, opts EnrollOptions) (*EnrollResult, error) {
	if err := securefs.EnsurePrivateDir(s.dir); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	existing, loadErr := s.Load()
	if !opts.Force {
		if loadErr != nil {
			return nil, loadErr
		}
		if existing != nil {
			return nil, fmt.Errorf("%w as %s; to replace its identity, enroll with --force and a new token", ErrAlreadyEnrolled, existing)
		}
	}

	alg := opts.Algorithm
	if alg == "" {
		alg = DefaultAlgorithm
	}
	res := &EnrollResult{}
	key, resp, err := s.enrollWith(ctx, client, opts, alg)
	if err != nil && alg != Ed25519 && api.IsUnsupportedKeyAlgorithm(err) {
		res.FellBack = true
		key, resp, err = s.enrollWith(ctx, client, opts, Ed25519)
	}
	if err != nil {
		_ = s.removeIfExists(newKeyFile)
		return nil, err
	}

	stamp := opts.Now.UTC().Format("20060102T150405Z")
	for _, name := range []string{KeyFile, MetaFile, NextKeyFile} {
		ok, err := s.exists(name)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		backup := s.path(name + ".bak-" + stamp)
		if err := os.Rename(s.path(name), backup); err != nil {
			return nil, fmt.Errorf("identity: keep old %s: %w", name, err)
		}
		res.Backups = append(res.Backups, backup)
	}
	if err := os.Rename(s.path(newKeyFile), s.path(KeyFile)); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	meta := Meta{ConnectorID: resp.ConnectorID, Name: resp.Name, APIURL: opts.APIURL, EnrolledAt: opts.Now.UTC().Truncate(time.Second)}
	if err := s.writeMeta(meta); err != nil {
		return nil, err
	}
	if err := securefs.SyncDir(s.dir); err != nil {
		return nil, err
	}
	res.Identity = &Identity{Meta: meta, key: key}
	return res, nil
}

// enrollWith creates a key of alg in newKeyFile and sends its public half
// with the enrollment token.
func (s *Store) enrollWith(ctx context.Context, client Enroller, opts EnrollOptions, alg Algorithm) (key crypto.Signer, resp *api.EnrollResponse, err error) {
	if key, err = generateKey(alg); err != nil {
		return nil, nil, fmt.Errorf("identity: generate key: %w", err)
	}
	if err := s.writeKey(newKeyFile, key); err != nil {
		return nil, nil, err
	}
	pub, err := EncodePublicKey(key)
	if err != nil {
		return nil, nil, err
	}
	req := api.EnrollRequest{
		Token:     opts.Token,
		PublicKey: pub,
		Version:   opts.Version,
		OS:        opts.OS,
		Arch:      opts.Arch,
	}
	if alg != Ed25519 {
		req.KeyAlgorithm = string(alg)
	}
	if resp, err = client.Enroll(ctx, req); err != nil {
		return nil, nil, err
	}
	return key, resp, nil
}
