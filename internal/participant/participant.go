// Package participant is the Participant app's cryptography: client steps 1
// to 7 of the feedback submission, between the two authenticated calls of the
// login and the anonymous POST. It is plain Go, tested natively; cmd/wasm
// compiles it to WebAssembly for the page. It encrypts and signs, and holds
// no decryption code (D13).
package participant

import (
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// RMin is the smallest ring this client signs over (D6, D16). It is compiled
// in, so a server that shrinks the ring cannot make a Participant sign where
// they would hide among too few others (client step 1).
const RMin = 10

// Errors of the checks in client steps 1 and 2. Their messages are shown to
// the Participant as they are.
var (
	ErrKey          = errors.New("participant: the key from the server is malformed")
	ErrRound        = errors.New("participant: the round from the server is malformed")
	ErrNotOpen      = errors.New("participant: the round is not open")
	ErrRingTooSmall = fmt.Errorf("participant: the round's ring has fewer than %d members, too few to hide among", RMin)
	ErrNotInRing    = errors.New("participant: your key is not in this round's ring: you enrolled after the round was created")
)

// Key is the Participant's LSAG key pair (pk_i, x_i), as enrollment-service
// hands it out after each login.
type Key struct {
	PublicKey []byte
	SecretKey []byte
}

// ParseKey reads the body of GET /api/enroll/v1/me/key. The signature checks
// the secret key itself, and that it belongs to the public key.
func ParseKey(body []byte) (Key, error) {
	var r protocol.KeyResponse
	if err := json.Unmarshal(body, &r, json.RejectUnknownMembers(true)); err != nil {
		clear(r.SecretKey)
		return Key{}, ErrKey
	}
	if len(r.PublicKey) != lsag.PublicKeySize || len(r.SecretKey) == 0 {
		clear(r.SecretKey)
		return Key{}, ErrKey
	}
	return Key{PublicKey: r.PublicKey, SecretKey: r.SecretKey}, nil
}

// Erase overwrites the secret key and forgets it (enrollment step 6). Go may
// have copied the bytes before, so this is best effort.
func (k *Key) Erase() {
	clear(k.SecretKey)
	k.SecretKey = nil
}

// Round is the open round, as this client uses it.
type Round struct {
	ID           uuid.UUID
	ClosesAt     time.Time
	EvaluatorKey []byte   // pk_E
	Ring         lrs.Ring // in canonical order, duplicates removed
}

// ParseRound reads the body of GET /api/rounds/v1/rounds/open and runs the
// round's part of client step 1: the round is open, pk_E is an ML-KEM-1024
// key, and the ring has at least RMin distinct members.
func ParseRound(body []byte) (Round, error) {
	var r protocol.RoundInfo
	if err := json.Unmarshal(body, &r, json.RejectUnknownMembers(true)); err != nil {
		return Round{}, ErrRound
	}
	if r.State != "open" {
		return Round{}, ErrNotOpen
	}
	id, err := uuid.Parse(r.RoundID)
	if err != nil {
		return Round{}, ErrRound
	}
	if _, err := mlkem.NewEncapsulationKey1024(r.EvaluatorKey); err != nil {
		return Round{}, ErrRound
	}
	ring, err := lrs.NewRing(r.Ring, lsag.PublicKeySize)
	if errors.Is(err, lrs.ErrEmptyRing) {
		return Round{}, ErrRingTooSmall
	}
	if err != nil {
		return Round{}, ErrRound
	}
	if ring.Len() < RMin {
		return Round{}, ErrRingTooSmall
	}
	return Round{ID: id, ClosesAt: r.ClosesAt, EvaluatorKey: r.EvaluatorKey, Ring: ring}, nil
}

// Signer returns the position of k's public key in the round's ring, the
// key's part of client step 1.
func (r Round) Signer(k Key) (int, error) {
	i := r.Ring.Index(k.PublicKey)
	if i < 0 {
		return 0, ErrNotInRing
	}
	return i, nil
}

// Fingerprint returns the round key's fingerprint as people compare it: the
// first 16 bytes of H(pk_E) as 8 groups of 4 hex digits. It is computed from
// the pk_E the item is encrypted to, so a Participant who checks it against
// the one the Evaluator shared knows that only the Evaluator can read them.
func (r Round) Fingerprint() string {
	h := protocol.PKEHash(r.EvaluatorKey)
	groups := make([]string, 8)
	for i := range groups {
		groups[i] = hex.EncodeToString(h[2*i : 2*i+2])
	}
	return strings.Join(groups, " ")
}

// Prepare builds the submission of message m to round r with key k: client
// steps 1 to 6. It checks the key and the message, pads, encrypts to pk_E
// under the round's header and signs over the ring in the round's link scope.
func Prepare(r Round, k Key, m []byte) (protocol.SubmitRequest, error) {
	return prepare(r, k, m, kem.Seal)
}

// sealFunc encrypts a padded message to pk_E with the header as AAD; kem.Seal
// is the one Prepare uses.
type sealFunc func(ek, plaintext, aad []byte) (c0, ct []byte, err error)

// prepare is Prepare with the encryption passed in, so that a test can replay
// the golden vector's fixed ML-KEM randomness.
func prepare(r Round, k Key, m []byte, seal sealFunc) (protocol.SubmitRequest, error) {
	signer, err := r.Signer(k)
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	if err := protocol.ValidateMessage(m); err != nil {
		return protocol.SubmitRequest{}, err
	}
	p, err := pad.Pad(m)
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	defer clear(p)
	h := protocol.Header{
		Version: protocol.Version,
		Suite:   protocol.SuiteV1,
		RoundID: r.ID,
		PKEHash: protocol.PKEHash(r.EvaluatorKey),
	}
	hdr, err := h.MarshalBinary()
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	c0, ct, err := seal(r.EvaluatorKey, p, hdr)
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	c, err := protocol.BuildEnvelope(h, c0, ct)
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	scope := lrs.Scope(protocol.TagLink, r.ID[:])
	sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), r.Ring, scope, signer, k.SecretKey)
	if err != nil {
		return protocol.SubmitRequest{}, err
	}
	return protocol.SubmitRequest{Envelope: c, Signature: sigma}, nil
}

// Receipt returns the receipt d that submission-service must answer with:
// SHA3-256("apocm/digest/v1" ‖ c ‖ σ) (client step 7).
func Receipt(s protocol.SubmitRequest) []byte {
	d := protocol.Receipt(s.Envelope, s.Signature)
	return d[:]
}
