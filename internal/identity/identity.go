// Package identity holds the connector's enrolled identity: a key pair
// whose public half KrakenKey stores at enrollment, and the connector id it
// was given. The connector proves it holds the private key to get
// short-lived API keys, so no long-lived API key has to live on the
// machine.
//
// The key is ECDSA P-384 (Algorithm ECDSAP384). Connectors enrolled before
// P-384 support have an Ed25519 key; they move to P-384 by rotating it
// once KrakenKey offers it (see TokenSource). The algorithm is the type of
// the key in identity.key, so the key file alone says which one it is.
//
// Files, under <data_dir>/identity (mode 0700):
//
//	identity.key       the private key, PKCS#8 PEM, mode 0600
//	connector.json     the connector id and name, mode 0600
//	identity.key.next  a new key during a rotation, until KrakenKey accepts it
//
// Private keys are never logged.
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/krakenkey/connector/internal/securefs"
)

// File and directory names.
const (
	DirName     = "identity"
	KeyFile     = "identity.key"
	NextKeyFile = "identity.key.next"
	MetaFile    = "connector.json"
	// newKeyFile holds the key of an enrollment in progress.
	newKeyFile = "identity.key.new"
)

// Signed message prefixes. Ed25519 keys sign the V1 messages, unchanged
// since the first release. Every other algorithm signs V2 messages, which
// name the algorithm, so a signature can't be carried over to another
// algorithm.
const (
	TokenMessageV1  = "KRAKENKEY-CONNECTOR-TOKEN-V1"
	RotateMessageV1 = "KRAKENKEY-CONNECTOR-ROTATE-V1"
	TokenMessageV2  = "KRAKENKEY-CONNECTOR-TOKEN-V2"
	RotateMessageV2 = "KRAKENKEY-CONNECTOR-ROTATE-V2"
)

// Algorithm is an identity key algorithm, as the API names it.
type Algorithm string

// Identity key algorithms.
const (
	// ECDSAP384 is ECDSA on P-384 with SHA-384. The public key is sent as
	// standard base64 of its SubjectPublicKeyInfo DER; signatures are
	// ASN.1 DER.
	ECDSAP384 Algorithm = "ecdsa-p384"
	// Ed25519 is the algorithm of connectors enrolled before P-384
	// support. The public key is sent as standard base64 of its 32 bytes;
	// signatures are 64 bytes.
	Ed25519 Algorithm = "ed25519"
)

// PreferredAlgorithms lists the algorithms this connector can use, best
// first. A new one (ML-DSA, for example) goes in front.
var PreferredAlgorithms = []Algorithm{ECDSAP384, Ed25519}

// DefaultAlgorithm is the algorithm new identities use.
const DefaultAlgorithm = ECDSAP384

// Name returns the algorithm's usual name, for messages.
func (a Algorithm) Name() string {
	switch a {
	case ECDSAP384:
		return "ECDSA P-384"
	case Ed25519:
		return "Ed25519"
	}
	return string(a)
}

// PickAlgorithm returns the first of PreferredAlgorithms that accepted
// lists, or false if there is none.
func PickAlgorithm(accepted []string) (Algorithm, bool) {
	for _, a := range PreferredAlgorithms {
		if slices.Contains(accepted, string(a)) {
			return a, true
		}
	}
	return "", false
}

// ErrAlreadyEnrolled means an identity exists and enroll was not forced.
var ErrAlreadyEnrolled = errors.New("this connector is already enrolled")

// Meta is what connector.json holds.
type Meta struct {
	ConnectorID string    `json:"connector_id"`
	Name        string    `json:"name"`
	APIURL      string    `json:"api_url"`
	EnrolledAt  time.Time `json:"enrolled_at"`
}

// Identity is a loaded identity. Its private keys are unexported and its
// String, GoString and LogValue methods print only the connector id, so it
// can be logged or printed safely.
type Identity struct {
	Meta
	// key is an ed25519.PrivateKey or a P-384 *ecdsa.PrivateKey.
	key crypto.Signer
	// next is the key of a rotation that may or may not have reached
	// KrakenKey, or nil.
	next crypto.Signer
}

func (i *Identity) String() string { return "connector " + i.ConnectorID }

// GoString keeps %#v from printing the keys.
func (i *Identity) GoString() string { return i.String() }

// LogValue keeps slog from printing the keys.
func (i *Identity) LogValue() slog.Value { return slog.StringValue(i.String()) }

// PublicKey returns the current public key in the API's encoding.
func (i *Identity) PublicKey() string {
	pub, _ := EncodePublicKey(i.key)
	return pub
}

// Algorithm returns the algorithm of the current key.
func (i *Identity) Algorithm() Algorithm {
	alg, _ := algorithmOf(i.key)
	return alg
}

// RotationPending reports whether an earlier rotation did not finish.
func (i *Identity) RotationPending() bool { return i.next != nil }

// algorithmOf returns the algorithm of a key this package can use.
func algorithmOf(key crypto.Signer) (Algorithm, error) {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if len(k) == ed25519.PrivateKeySize {
			return Ed25519, nil
		}
	case *ecdsa.PrivateKey:
		if k != nil && k.Curve == elliptic.P384() {
			return ECDSAP384, nil
		}
	}
	return "", fmt.Errorf("identity: unsupported key type %T", key)
}

// EncodePublicKey encodes the public half of key as the API expects it:
// Ed25519 as standard, padded base64 of the raw 32 bytes, ECDSA P-384 as
// standard base64 of the SubjectPublicKeyInfo DER (uncompressed point).
func EncodePublicKey(key crypto.Signer) (string, error) {
	alg, err := algorithmOf(key)
	if err != nil {
		return "", err
	}
	switch alg {
	case Ed25519:
		return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), nil
	default:
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			return "", fmt.Errorf("identity: encode public key: %w", err)
		}
		return base64.StdEncoding.EncodeToString(der), nil
	}
}

// Timestamp formats t as RFC 3339 UTC with second precision.
func Timestamp(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

// nonceBytes is the number of random bytes in a nonce: 43 characters
// once encoded, within the API's 16 bytes to 64 characters.
const nonceBytes = 32

// NewNonce returns base64url (unpadded) of 32 random bytes.
func NewNonce() (string, error) {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenMessage is the V1 message an Ed25519 key signs for POST
// /connectors/token.
func TokenMessage(connectorID, timestamp, nonce string) []byte {
	return []byte(strings.Join([]string{TokenMessageV1, connectorID, timestamp, nonce}, "\n"))
}

// TokenMessageFor is the message a key of alg signs for POST
// /connectors/token: V1 for Ed25519, otherwise V2 with the algorithm on
// the second line.
func TokenMessageFor(alg Algorithm, connectorID, timestamp, nonce string) []byte {
	if alg == Ed25519 {
		return TokenMessage(connectorID, timestamp, nonce)
	}
	return []byte(strings.Join([]string{TokenMessageV2, string(alg), connectorID, timestamp, nonce}, "\n"))
}

// RotateMessage is the V1 message an Ed25519 key signs for POST
// /connectors/rotate to another Ed25519 key.
func RotateMessage(connectorID, newPublicKey, timestamp, nonce string) []byte {
	return []byte(strings.Join([]string{RotateMessageV1, connectorID, newPublicKey, timestamp, nonce}, "\n"))
}

// RotateUsesV2 reports whether a rotation from current to next signs the
// V2 message with both keys. Only Ed25519 to Ed25519 keeps V1, signed by
// the current key alone.
func RotateUsesV2(current, next Algorithm) bool {
	return current != Ed25519 || next != Ed25519
}

// RotateMessageFor is the message signed for POST /connectors/rotate: V1
// for Ed25519 to Ed25519, otherwise V2 naming both algorithms.
func RotateMessageFor(current, next Algorithm, connectorID, newPublicKey, timestamp, nonce string) []byte {
	if !RotateUsesV2(current, next) {
		return RotateMessage(connectorID, newPublicKey, timestamp, nonce)
	}
	return []byte(strings.Join([]string{RotateMessageV2, string(current), string(next),
		connectorID, newPublicKey, timestamp, nonce}, "\n"))
}

// sign returns standard base64 of the signature of msg: Ed25519, or ECDSA
// with SHA-384 in ASN.1 DER.
func sign(key crypto.Signer, msg []byte) (string, error) {
	var sig []byte
	var err error
	switch k := key.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, msg)
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P384() {
			return "", errors.New("identity: only P-384 ECDSA keys are supported")
		}
		digest := sha512.Sum384(msg)
		sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
	default:
		err = fmt.Errorf("identity: unsupported key type %T", key)
	}
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// Store reads and writes the identity files.
type Store struct {
	dir string
}

// NewStore returns the store for dataDir. It touches nothing on disk.
func NewStore(dataDir string) *Store { return &Store{dir: filepath.Join(dataDir, DirName)} }

// Dir returns the identity directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// Load returns the identity, or nil if the connector is not enrolled. The
// directory and files must be private (see securefs.CheckPrivate).
func (s *Store) Load() (*Identity, error) {
	if err := securefs.CheckPrivate(s.dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	keyExists, err := s.exists(KeyFile)
	if err != nil {
		return nil, err
	}
	metaExists, err := s.exists(MetaFile)
	if err != nil {
		return nil, err
	}
	switch {
	case !keyExists && !metaExists:
		return nil, nil
	case keyExists != metaExists:
		return nil, fmt.Errorf("identity in %s is incomplete (an interrupted enrollment?); enroll again with a new token and --force", s.dir)
	}

	id := &Identity{}
	data, err := s.readPrivate(MetaFile)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &id.Meta); err != nil {
		return nil, fmt.Errorf("identity: parse %s: %w", s.path(MetaFile), err)
	}
	if id.ConnectorID == "" {
		return nil, fmt.Errorf("identity: %s has no connector id", s.path(MetaFile))
	}
	if id.key, err = s.readKey(KeyFile); err != nil {
		return nil, err
	}
	nextExists, err := s.exists(NextKeyFile)
	if err != nil {
		return nil, err
	}
	if nextExists {
		if id.next, err = s.readKey(NextKeyFile); err != nil {
			return nil, err
		}
	}
	return id, nil
}

func (s *Store) exists(name string) (bool, error) {
	_, err := os.Lstat(s.path(name))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("identity: %w", err)
}

func (s *Store) readPrivate(name string) ([]byte, error) {
	p := s.path(name)
	if err := securefs.CheckPrivate(p); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	return data, nil
}

// readKey reads a PKCS#8 PEM key: Ed25519 or ECDSA P-384.
func (s *Store) readKey(name string) (crypto.Signer, error) {
	data, err := s.readPrivate(name)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("identity: %s is not a PEM private key", s.path(name))
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: %s: parse key failed", s.path(name))
	}
	key, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("identity: %s is not an Ed25519 or ECDSA P-384 key", s.path(name))
	}
	if _, err := algorithmOf(key); err != nil {
		return nil, fmt.Errorf("identity: %s is not an Ed25519 or ECDSA P-384 key", s.path(name))
	}
	return key, nil
}

func (s *Store) writeKey(name string, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := securefs.WriteFile(s.path(name), data); err != nil {
		return fmt.Errorf("identity: write %s: %w", name, err)
	}
	return nil
}

func (s *Store) writeMeta(m Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := securefs.WriteFile(s.path(MetaFile), data); err != nil {
		return fmt.Errorf("identity: write %s: %w", MetaFile, err)
	}
	return nil
}

// generateKey creates a new key of alg.
func generateKey(alg Algorithm) (crypto.Signer, error) {
	switch alg {
	case Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case ECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	return nil, fmt.Errorf("identity: unsupported key algorithm %q", alg)
}

// removeIfExists removes a file in the identity directory and syncs it.
func (s *Store) removeIfExists(name string) error {
	if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("identity: %w", err)
	}
	return securefs.SyncDir(s.dir)
}

// promoteNext makes the rotation key the current key, in one rename.
func (s *Store) promoteNext() error {
	if err := os.Rename(s.path(NextKeyFile), s.path(KeyFile)); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return securefs.SyncDir(s.dir)
}
