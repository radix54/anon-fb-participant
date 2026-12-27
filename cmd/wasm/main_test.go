//go:build js && wasm

package main

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json/v2"
	"strings"
	"syscall/js"
	"testing"
	"time"
	"uuid"

	"github.com/radix54/anon-fb-participant/internal/participant"
	protocol "github.com/radix54/anon-fb-protocol"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// TestSubmissionFlow drives the module as the page does: hold the key, check
// the round, prepare the submission. The request must verify, the receipt
// must match it, and the key must be gone afterwards.
func TestSubmissionFlow(t *testing.T) {
	keyJSON, roundJSON := fixture(t, true)
	if out := call(holdKey, keyJSON); out["error"] != nil {
		t.Fatal(out["error"])
	}
	check := call(checkRound, roundJSON)
	if check["error"] != nil || check["ringSize"] != participant.RMin || len(check["fingerprint"].(string)) != 39 {
		t.Fatalf("checkRound = %v", check)
	}
	out := call(prepareSubmission, roundJSON, "Clear lectures.")
	if out["error"] != nil {
		t.Fatal(out["error"])
	}
	var req protocol.SubmitRequest
	if err := json.Unmarshal([]byte(out["request"].(string)), &req, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	r, err := participant.ParseRound([]byte(roundJSON))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (lsag.Scheme{}).Verify(protocol.SignedMessage(req.Envelope), r.Ring, lrs.Scope(protocol.TagLink, r.ID[:]), req.Signature); err != nil {
		t.Fatalf("the request does not verify: %v", err)
	}
	if out["receipt"] != base64.StdEncoding.EncodeToString(participant.Receipt(req)) {
		t.Fatal("the receipt does not match the request")
	}
	if again := call(prepareSubmission, roundJSON, "Again."); again["error"] != errNoKey.Error() {
		t.Fatalf("a second submission without holdKey: %v", again)
	}
}

// TestForgetKey checks that nothing can be signed after the Participant left.
func TestForgetKey(t *testing.T) {
	keyJSON, roundJSON := fixture(t, true)
	if out := call(holdKey, keyJSON); out["error"] != nil {
		t.Fatal(out["error"])
	}
	if out := call(forgetKey); out["error"] != nil {
		t.Fatal(out["error"])
	}
	if out := call(prepareSubmission, roundJSON, "After leaving."); out["error"] != errNoKey.Error() {
		t.Fatalf("a submission after forgetKey: %v", out)
	}
}

// TestRefusals checks that bad input comes back as {error}, never as a
// panic, and that a refused submission keeps the key for the next attempt.
func TestRefusals(t *testing.T) {
	for _, args := range [][]any{nil, {1}, {"{"}} {
		if out := call(holdKey, args...); out["error"] == nil {
			t.Errorf("holdKey%v: %v, want an error", args, out)
		}
	}
	keyJSON, roundJSON := fixture(t, true)
	if out := call(holdKey, keyJSON); out["error"] != nil {
		t.Fatal(out["error"])
	}
	cases := []struct {
		name string
		f    func(js.Value, []js.Value) any
		args []any
	}{
		{"checkRound with bad JSON", checkRound, []any{"["}},
		{"prepareSubmission without a message", prepareSubmission, []any{roundJSON}},
		{"prepareSubmission with an empty message", prepareSubmission, []any{roundJSON, ""}},
		{"prepareSubmission with a message that is not ASCII", prepareSubmission, []any{roundJSON, "caffè"}},
	}
	for _, c := range cases {
		if out := call(c.f, c.args...); out["error"] == nil {
			t.Errorf("%s: %v, want an error", c.name, out)
		}
	}
	if out := call(prepareSubmission, roundJSON, "Fine after all."); out["error"] != nil {
		t.Fatalf("a refused submission lost the key: %v", out["error"])
	}

	outsiderKey, outsiderRound := fixture(t, false)
	if out := call(holdKey, outsiderKey); out["error"] != nil {
		t.Fatal(out["error"])
	}
	if out := call(checkRound, outsiderRound); out["error"] == nil || !strings.Contains(out["error"].(string), "not in this round's ring") {
		t.Errorf("checkRound for an outsider: %v", out)
	}
}

// fixture returns a key and an open round with a ring of RMin members, as the
// two services send them. The key is in the ring if member is true.
func fixture(t *testing.T, member bool) (keyJSON, roundJSON string) {
	t.Helper()
	var ring [][]byte
	var key protocol.KeyResponse
	for i := range participant.RMin + 1 {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			key = protocol.KeyResponse{PublicKey: pk, SecretKey: sk}
			if !member {
				continue
			}
		}
		if len(ring) < participant.RMin {
			ring = append(ring, pk)
		}
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	pkE := dk.EncapsulationKey().Bytes()
	hash := protocol.PKEHash(pkE)
	now := time.Now().UTC()
	info := protocol.RoundInfo{
		RoundID: uuid.NewV4().String(), OpensAt: now, ClosesAt: now.Add(time.Hour), State: "open",
		EvaluatorKey: pkE, EvaluatorKeyHash: hash[:], Ring: ring,
	}
	return marshal(t, key), marshal(t, info)
}

// call invokes a binding as the page would and returns its result object.
func call(f func(js.Value, []js.Value) any, args ...any) map[string]any {
	values := make([]js.Value, len(args))
	for i, a := range args {
		values[i] = js.ValueOf(a)
	}
	return f(js.Undefined(), values).(map[string]any)
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
