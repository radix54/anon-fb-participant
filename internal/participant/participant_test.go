package participant

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/kem"
	"github.com/radix54/crypto-envelope/keyfile"
	"github.com/radix54/crypto-envelope/pad"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// TestPrepareVerifiesAndOpens checks a submission the way submission-service
// and the Evaluator do: the envelope parses and names the round and its key,
// the signature verifies over the ring in the round's scope, and the key file
// decrypts the message.
func TestPrepareVerifiesAndOpens(t *testing.T) {
	keys, ring := newMembers(t, RMin)
	r, seed := newRound(t, ring)
	msg := []byte("The course was clear.\nMore exercises would help.")
	s, err := Prepare(r, keys[3], msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Envelope) != protocol.EnvelopeSize || len(s.Signature) != (lsag.Scheme{}).SignatureSize(RMin) {
		t.Fatalf("sizes %d and %d", len(s.Envelope), len(s.Signature))
	}
	env, err := protocol.ParseEnvelope(s.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if env.Header.RoundID != r.ID || env.Header.PKEHash != protocol.PKEHash(r.EvaluatorKey) {
		t.Fatal("the header names another round or key")
	}
	if _, err := (lsag.Scheme{}).Verify(protocol.SignedMessage(s.Envelope), ring, scope(r), s.Signature); err != nil {
		t.Fatalf("the signature does not verify: %v", err)
	}
	hdr, err := env.Header.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	p, err := kem.Open(seed, env.C0, env.CT, hdr)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pad.Unpad(p)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decrypted %q, %v; want %q", got, err, msg)
	}
}

// TestPrepareLinksPerRound checks the link tags: the same member gets the
// same tag twice in one round (FR4), another member or another round a
// different one (SR5).
func TestPrepareLinksPerRound(t *testing.T) {
	keys, ring := newMembers(t, RMin)
	r1, _ := newRound(t, ring)
	r2, _ := newRound(t, ring)
	tag := func(r Round, k Key) string {
		s, err := Prepare(r, k, []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(s.Envelope), ring, scope(r), s.Signature)
		if err != nil {
			t.Fatal(err)
		}
		return string(tag)
	}
	first := tag(r1, keys[0])
	if tag(r1, keys[0]) != first {
		t.Error("one member got two tags in one round")
	}
	if tag(r1, keys[1]) == first {
		t.Error("two members got the same tag")
	}
	if tag(r2, keys[0]) == first {
		t.Error("one member got the same tag in two rounds")
	}
}

// TestPrepareMatchesGoldenVector replays the protocol's golden vector with
// its fixed ML-KEM randomness: the envelope must come out byte for byte, and
// a new signature must verify with the vector's tag. The vector is a copy of
// anon-fb-protocol's testdata/golden-v1.json.
func TestPrepareMatchesGoldenVector(t *testing.T) {
	v := loadGolden(t)
	dk, err := keyfile.Decode(unhex(t, v.Seed))
	if err != nil {
		t.Fatal(err)
	}
	members := make([][]byte, len(v.Ring))
	for i, k := range v.Ring {
		members[i] = unhex(t, k)
	}
	ring, err := lrs.NewRing(members, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	r := Round{ID: uuid.UUID(unhex(t, v.RoundID)), EvaluatorKey: dk.EncapsulationKey().Bytes(), Ring: ring}
	k := Key{PublicKey: ring.Key(v.Signer), SecretKey: unhex(t, v.SignerSecret)}

	s, err := prepare(r, k, []byte(v.Message), goldenSeal(unhex(t, v.Random)))
	if err != nil {
		t.Fatal(err)
	}
	check(t, "envelope", s.Envelope, v.Envelope)
	tag, err := lsag.Scheme{}.Verify(protocol.SignedMessage(s.Envelope), ring, scope(r), s.Signature)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "tag", tag, v.Tag)
	check(t, "receipt", Receipt(protocol.SubmitRequest{Envelope: unhex(t, v.Envelope), Signature: unhex(t, v.Signature)}), v.Receipt)
	if got, want := r.Fingerprint(), "fcb4 466f 818b bdae c4c7 20cd aa9f 994e"; got != want || !strings.HasPrefix(v.PKEHash, strings.ReplaceAll(want, " ", "")) {
		t.Errorf("fingerprint %q, want %q, the first half of H(pk_E)", got, want)
	}
}

// TestPrepareRejects checks the refusals of client steps 1 and 2.
func TestPrepareRejects(t *testing.T) {
	keys, ring := newMembers(t, RMin)
	r, _ := newRound(t, ring)
	outsiders, _ := newMembers(t, 1)
	swapped := Key{PublicKey: keys[0].PublicKey, SecretKey: keys[1].SecretKey}
	cases := []struct {
		name string
		key  Key
		msg  []byte
		want error
	}{
		{"outsider", outsiders[0], []byte("hi"), ErrNotInRing},
		{"empty message", keys[0], nil, protocol.ErrMessage},
		{"message too long", keys[0], bytes.Repeat([]byte("a"), protocol.MaxMessageSize+1), protocol.ErrMessage},
		{"not ASCII", keys[0], []byte("caffè"), protocol.ErrMessage},
		{"tab", keys[0], []byte("a\tb"), protocol.ErrMessage},
		{"another member's secret", swapped, []byte("hi"), lrs.ErrNotMember},
		{"malformed secret", Key{PublicKey: keys[0].PublicKey, SecretKey: []byte{1, 2, 3}}, []byte("hi"), lrs.ErrInvalidSecretKey},
	}
	for _, c := range cases {
		if _, err := Prepare(r, c.key, c.msg); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := Prepare(r, keys[0], bytes.Repeat([]byte("a"), protocol.MaxMessageSize)); err != nil {
		t.Errorf("a message of the maximum size: %v", err)
	}
}

// TestPrepareLeavesInputsAlone checks that preparing neither changes the
// secret key nor keeps the message: a second submission with the same key
// works.
func TestPrepareLeavesInputsAlone(t *testing.T) {
	keys, ring := newMembers(t, RMin)
	r, _ := newRound(t, ring)
	sk := bytes.Clone(keys[0].SecretKey)
	msg := []byte("unchanged")
	if _, err := Prepare(r, keys[0], msg); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys[0].SecretKey, sk) || string(msg) != "unchanged" {
		t.Fatal("Prepare changed its inputs")
	}
	if _, err := Prepare(r, keys[0], msg); err != nil {
		t.Fatal(err)
	}
}

// TestParseKey checks the parser of enrollment-service's answer.
func TestParseKey(t *testing.T) {
	keys, _ := newMembers(t, 1)
	good := keyBody(t, keys[0].PublicKey, keys[0].SecretKey)
	k, err := ParseKey(good)
	if err != nil || !bytes.Equal(k.PublicKey, keys[0].PublicKey) || !bytes.Equal(k.SecretKey, keys[0].SecretKey) {
		t.Fatalf("ParseKey = %v, %v", k, err)
	}
	bad := map[string][]byte{
		"not JSON":       []byte("{"),
		"unknown member": []byte(`{"pk":"","sk":"","x":1}`),
		"short pk":       keyBody(t, keys[0].PublicKey[:31], keys[0].SecretKey),
		"no sk":          keyBody(t, keys[0].PublicKey, nil),
		"not base64":     []byte(`{"pk":"!","sk":"AA=="}`),
	}
	for name, body := range bad {
		if _, err := ParseKey(body); !errors.Is(err, ErrKey) {
			t.Errorf("%s: got %v, want ErrKey", name, err)
		}
	}
}

// TestParseRound checks the parser of round-service's open round, with the
// round's part of client step 1.
func TestParseRound(t *testing.T) {
	_, ring := newMembers(t, RMin)
	info := roundInfo(t, ring)
	r, err := ParseRound(encode(t, info))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID.String() != info.RoundID || !r.ClosesAt.Equal(info.ClosesAt) || !bytes.Equal(r.EvaluatorKey, info.EvaluatorKey) || r.Ring.Len() != RMin {
		t.Fatal("the parsed round differs from the one sent")
	}

	small := roundInfo(t, ring)
	small.Ring = small.Ring[:RMin-1]
	repeated := roundInfo(t, ring)
	repeated.Ring[0] = repeated.Ring[1]
	empty := roundInfo(t, ring)
	empty.Ring = [][]byte{}
	scheduled := roundInfo(t, ring)
	scheduled.State = "scheduled"
	badID := roundInfo(t, ring)
	badID.RoundID = "not-a-uuid"
	badKey := roundInfo(t, ring)
	badKey.EvaluatorKey = badKey.EvaluatorKey[:100]
	notAKey := roundInfo(t, ring)
	notAKey.EvaluatorKey = bytes.Repeat([]byte{0xff}, protocol.EvaluatorKeySize)
	badMember := roundInfo(t, ring)
	badMember.Ring[2] = badMember.Ring[2][:31]
	cases := []struct {
		name string
		body []byte
		want error
	}{
		{"ring below R_MIN", encode(t, small), ErrRingTooSmall},
		{"ring below R_MIN once deduplicated", encode(t, repeated), ErrRingTooSmall},
		{"empty ring", encode(t, empty), ErrRingTooSmall},
		{"scheduled", encode(t, scheduled), ErrNotOpen},
		{"bad round ID", encode(t, badID), ErrRound},
		{"short pk_E", encode(t, badKey), ErrRound},
		{"pk_E not a key", encode(t, notAKey), ErrRound},
		{"short ring member", encode(t, badMember), ErrRound},
		{"not JSON", []byte("["), ErrRound},
		{"unknown member", []byte(`{"rid":"x","extra":true}`), ErrRound},
	}
	for _, c := range cases {
		if _, err := ParseRound(c.body); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// TestErase checks that Erase overwrites the secret key in place.
func TestErase(t *testing.T) {
	keys, _ := newMembers(t, 1)
	sk := keys[0].SecretKey
	keys[0].Erase()
	if keys[0].SecretKey != nil || !bytes.Equal(sk, make([]byte, len(sk))) {
		t.Fatal("the secret key survived Erase")
	}
}

// FuzzParseKey checks that the key parser never panics and returns only
// well-formed keys.
func FuzzParseKey(f *testing.F) {
	pk, sk, err := lsag.Scheme{}.GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	good, err := json.Marshal(protocol.KeyResponse{PublicKey: pk, SecretKey: sk})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"pk":null,"sk":null}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		k, err := ParseKey(body)
		if err == nil && (len(k.PublicKey) != lsag.PublicKeySize || len(k.SecretKey) == 0) {
			t.Fatalf("accepted a key with sizes %d and %d", len(k.PublicKey), len(k.SecretKey))
		}
	})
}

// FuzzParseRound checks that the round parser never panics and returns only
// rounds that pass client step 1.
func FuzzParseRound(f *testing.F) {
	var keys [][]byte
	for range RMin {
		pk, _, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			f.Fatal(err)
		}
		keys = append(keys, pk)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		f.Fatal(err)
	}
	good, err := json.Marshal(protocol.RoundInfo{
		RoundID: uuid.NewV4().String(), State: "open", ClosesAt: time.Now(),
		EvaluatorKey: dk.EncapsulationKey().Bytes(), Ring: keys,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"rid":"","state":"open","ring":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := ParseRound(body)
		if err == nil && (r.Ring.Len() < RMin || len(r.EvaluatorKey) != protocol.EvaluatorKeySize) {
			t.Fatalf("accepted a ring of %d and a pk_E of %d bytes", r.Ring.Len(), len(r.EvaluatorKey))
		}
	})
}

// newMembers returns n fresh members and the ring of their public keys.
func newMembers(t *testing.T, n int) ([]Key, lrs.Ring) {
	t.Helper()
	keys := make([]Key, n)
	pks := make([][]byte, n)
	for i := range keys {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i], pks[i] = Key{PublicKey: pk, SecretKey: sk}, pk
	}
	ring, err := lrs.NewRing(pks, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	return keys, ring
}

// newRound returns an open round over ring with a fresh Evaluator key, and
// that key's file.
func newRound(t *testing.T, ring lrs.Ring) (Round, []byte) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	return Round{ID: uuid.NewV4(), EvaluatorKey: dk.EncapsulationKey().Bytes(), Ring: ring}, keyfile.Encode(dk)
}

// roundInfo returns what round-service sends for an open round over ring.
func roundInfo(t *testing.T, ring lrs.Ring) protocol.RoundInfo {
	t.Helper()
	r, _ := newRound(t, ring)
	members := make([][]byte, ring.Len())
	for i := range members {
		members[i] = ring.Key(i)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	hash := protocol.PKEHash(r.EvaluatorKey)
	return protocol.RoundInfo{
		RoundID: r.ID.String(), OpensAt: now, ClosesAt: now.Add(time.Hour), State: "open",
		EvaluatorKey: r.EvaluatorKey, EvaluatorKeyHash: hash[:], Ring: members,
	}
}

// keyBody returns what enrollment-service sends for a key.
func keyBody(t *testing.T, pk, sk []byte) []byte {
	t.Helper()
	return encode(t, protocol.KeyResponse{PublicKey: pk, SecretKey: sk})
}

// encode marshals v as a service would.
func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// scope is the round's LSAG link scope.
func scope(r Round) []byte { return lrs.Scope(protocol.TagLink, r.ID[:]) }

// goldenSeal is client step 4 with fixed ML-KEM randomness, built from the
// standard library alone: (ss, c0) from mlkemtest, then HKDF-SHA3-256 and
// AES-256-GCM with the header as AAD.
func goldenSeal(random []byte) sealFunc {
	return func(ek, p, hdr []byte) ([]byte, []byte, error) {
		key, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, nil, err
		}
		ss, c0, err := mlkemtest.Encapsulate1024(key, random)
		if err != nil {
			return nil, nil, err
		}
		okm, err := hkdf.Key(sha3.New256, ss, nil, "", 44)
		if err != nil {
			return nil, nil, err
		}
		block, err := aes.NewCipher(okm[:32])
		if err != nil {
			return nil, nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, nil, err
		}
		return c0, aead.Seal(nil, okm[32:], p, hdr), nil
	}
}

// golden is testdata/golden-v1.json, the fields this package checks.
type golden struct {
	Seed, Random, RoundID, Message string
	Ring                           []string
	Signer                         int
	SignerSecret                   string
	PKEHash, Envelope, Signature   string
	Tag, Receipt                   string
}

func loadGolden(t *testing.T) golden {
	t.Helper()
	data, err := os.ReadFile("testdata/golden-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v golden
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// check compares got with the vector's hex value want, and reports where
// they first differ.
func check(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	w := unhex(t, want)
	if bytes.Equal(got, w) {
		return
	}
	i := 0
	for i < len(got) && i < len(w) && got[i] == w[i] {
		i++
	}
	t.Fatalf("%s differs from the vector at byte %d (%d bytes, want %d)", name, i, len(got), len(w))
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
