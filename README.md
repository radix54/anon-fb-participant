[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.md)

# anon-fb-participant

Participant web app: signs in, pads, encrypts to pk_E and signs with LSAG in Go WebAssembly, then submits without credentials.

Part of the anonymous feedback system (anon-fb).

The WebAssembly build exposes only padding, encryption and signing. It contains
no decryption code. It is served from its own origin, `participant.localhost`.

## How it works

1. Sign-in: the OIDC authorization code flow with PKCE (S256) against
   Keycloak, client `apocm-participant`. The tokens stay in the page's memory.
   An expired access token is renewed with the refresh token.
2. Login: two authenticated calls, always both, `GET /api/enroll/v1/me/key` and
   `GET /api/rounds/v1/rounds/open`. Without a key the page offers
   `POST /api/enroll/v1/me`. With a key and no open round it offers to leave:
   `DELETE /api/enroll/v1/me` deletes the key pair, and the module forgets its
   copy. Both are refused while a round is open.
   Whoever is enrolled when a round opens is in its ring.
3. Before the Participant writes, the module checks the round: the ring has at
   least R_MIN = 10 members, compiled in, and holds the
   Participant's key. The page shows the ring size, the closing time and the
   round key's fingerprint, to compare with the one the Evaluator shared.
4. The module pads the message, seals it to pk_E, signs the envelope with LSAG
   over the ring with the round's link scope, and returns the request body.
5. The page posts it to `POST /api/submit/v1/rounds/{rid}/feedback` with no
   token and no cookie (`credentials: "omit"`), then compares the receipt in
   the answer with the one the module computed, and shows it. The receipt says
   the item is stored, not that it is valid: signatures are checked when the
   round closes. If the round is published, anyone can find the receipt in the
   public database, at `https://viewer.localhost`. If the server fails or
   cannot be reached, the page keeps the signed item and offers to send it
   again. The server stores one item once, so sending it twice does no harm.

## WebAssembly API

The module sets `globalThis.anonfb`. JSON bodies cross the boundary as text,
exactly as the services sent them. A failure returns `{error}`.

| Function | Returns |
| --- | --- |
| `holdKey(keyJSON)` | `{}`. Keeps the key from the enrollment answer in the module |
| `forgetKey()` | `{}`. Erases the held key, after the Participant left |
| `checkRound(roundJSON)` | `{fingerprint, ringSize}`: the checks before writing |
| `prepareSubmission(roundJSON, message)` | `{request, receipt, receiptHex}`: the body to post and the receipt to expect |

The key lives in the module's memory only, never in the page's storage. A
successful `prepareSubmission` erases it, so each submission fetches the key
again. A failed one keeps it, so the Participant can fix the message.

## No decryption in the build

`wasm_test.go` builds the module and reads its symbol table. It fails if the
build holds `kem.Open`, `keyfile.Decode`, `pad.Unpad`, `NewDecapsulationKey1024`,
an exported `Decapsulate` method or the internal ML-KEM-1024 decapsulation.
One decapsulation symbol remains:
the standard library's FIPS 140-3 self-test links its ML-KEM-768 `kemDecaps`
into any program that uses `crypto/mlkem`. It runs on fixed test vectors and
cannot be called from the page.

## Layout

| Path | Contents |
| --- | --- |
| `internal/participant` | Parsing and checking the key and the round, the submission, the receipt |
| `cmd/wasm` | The `globalThis.anonfb` bindings, tested in Node.js |
| `web/` | The page: `index.html`, `app.js`, `oidc.js` (sign-in), `style.css` |
| `test/` | Tests of `oidc.js` in Node.js, run by `page_test.go` |
| `wasm_test.go` | The check for decryption code above |
| `internal/participant/testdata/golden-v1.json` | anon-fb-protocol's golden vector, which the build must reproduce byte for byte |

The Dockerfile builds `app.wasm`, adds Go's `wasm_exec.js` and serves both with
`web/` from Caddy. The edge Caddy in the anon-fb repository adds TLS and the
security headers, including a CSP that allows only this origin and Keycloak.

## Development

```sh
make init       # once per clone: install Go tools, enable the commit-msg hook
make vet test   # vet and run the tests
make lint       # golangci-lint
make shellcheck # ShellCheck (native if installed, else Docker)
make fuzz       # run every fuzz target for FUZZTIME (default 30s)
make wasm       # build, vet and lint the WebAssembly module; test it in Node.js
```

## Authors
### Group: Deep Thought
- 267234 Marco Egidio Pusceddu (@MARCO5P)
- 267646 Lorenzo Radice (@ozneroL541)

## License
Copyright (C) 2026 Marco Egidio Pusceddu, Lorenzo Radice

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see http://www.gnu.org/licenses/.
