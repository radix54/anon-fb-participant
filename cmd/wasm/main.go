//go:build js && wasm

// Command wasm exposes the Participant's cryptography to the page as
// globalThis.anonfb. The page makes every request; this module only parses,
// checks, encrypts and signs. Each function returns a plain object; a failure
// returns {error: message}. It holds no decryption code.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"
	"syscall/js"

	"github.com/radix54/anon-fb-participant/internal/participant"
	protocol "github.com/radix54/anon-fb-protocol"
)

// errNoKey means no key is held: the last one signed already, or none came.
var errNoKey = errors.New("participant: no key is loaded, sign in again")

// held is the Participant's key from holdKey until the next signature, or until
// forgetKey. It lives in this module's memory only, never in the page's storage.
var held participant.Key

func main() {
	js.Global().Set("anonfb", js.ValueOf(map[string]any{
		"holdKey":           js.FuncOf(holdKey),
		"forgetKey":         js.FuncOf(forgetKey),
		"checkRound":        js.FuncOf(checkRound),
		"prepareSubmission": js.FuncOf(prepareSubmission),
	}))
	select {}
}

// holdKey(keyJSON) takes the body of GET /api/enroll/v1/me/key and keeps the
// key in this module. A key held before is erased. It returns {}.
func holdKey(_ js.Value, args []js.Value) any {
	body, err := text(args, 0)
	if err != nil {
		return fail(err)
	}
	k, err := participant.ParseKey(body)
	clear(body)
	if err != nil {
		return fail(err)
	}
	held.Erase()
	held = k
	return map[string]any{}
}

// forgetKey() erases the held key, after the Participant left. It returns {}.
func forgetKey(js.Value, []js.Value) any {
	held.Erase()
	return map[string]any{}
}

// checkRound(roundJSON) takes the body of GET /api/rounds/v1/rounds/open and
// checks it before the Participant writes: the ring is large enough and holds
// the held key. It returns {fingerprint, ringSize}: the round key's
// fingerprint to compare with the one the Evaluator shared, and |R|.
func checkRound(_ js.Value, args []js.Value) any {
	r, err := round(args)
	if err != nil {
		return fail(err)
	}
	if _, err := r.Signer(held); err != nil {
		return fail(err)
	}
	return map[string]any{"fingerprint": protocol.Fingerprint(protocol.PKEHash(r.EvaluatorKey)), "ringSize": r.Ring.Len()}
}

// prepareSubmission(roundJSON, message) builds the submission with the held
// key, then erases the key: another submission needs holdKey again. It returns
// {request, receipt, receiptHex}: the JSON body to POST without credentials,
// and the receipt the answer must carry, in base64 as in that answer and in hex
// to show.
func prepareSubmission(_ js.Value, args []js.Value) any {
	if held.SecretKey == nil {
		return fail(errNoKey)
	}
	r, err := round(args)
	if err != nil {
		return fail(err)
	}
	msg, err := text(args, 1)
	if err != nil {
		return fail(err)
	}
	s, err := participant.Prepare(r, held, msg)
	clear(msg)
	if err != nil {
		return fail(err)
	}
	held.Erase()
	request, err := json.Marshal(s)
	if err != nil {
		return fail(err)
	}
	d := participant.Receipt(s)
	return map[string]any{
		"request":    string(request),
		"receipt":    base64.StdEncoding.EncodeToString(d),
		"receiptHex": hex.EncodeToString(d),
	}
}

// round parses the first argument as the open round.
func round(args []js.Value) (participant.Round, error) {
	body, err := text(args, 0)
	if err != nil {
		return participant.Round{}, err
	}
	return participant.ParseRound(body)
}

// text returns argument i as bytes, if it is a string.
func text(args []js.Value, i int) ([]byte, error) {
	if i >= len(args) || args[i].Type() != js.TypeString {
		return nil, errors.New("participant: expected a string argument")
	}
	return []byte(args[i].String()), nil
}

// fail returns err as {error}, a sentence for the page to show: without the
// package name in front, with a capital letter and a full stop.
func fail(err error) map[string]any {
	_, msg, ok := strings.Cut(err.Error(), ": ")
	if !ok || msg == "" {
		msg = err.Error()
	}
	return map[string]any{"error": strings.ToUpper(msg[:1]) + msg[1:] + "."}
}
