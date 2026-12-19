//go:build js && wasm

// Command wasm exposes the Participant crypto to the page as globalThis.anonfb.
package main

import "syscall/js"

func notImplemented(js.Value, []js.Value) any {
	return map[string]any{"error": "not implemented"}
}

func main() {
	js.Global().Set("anonfb", js.ValueOf(map[string]any{
		"version":           "0.1.0-dev",
		"prepareSubmission": js.FuncOf(notImplemented), // round + key + message -> {c, sigma}
		"receipt":           js.FuncOf(notImplemented), // (c, sigma) -> receipt d
	}))
	select {}
}
