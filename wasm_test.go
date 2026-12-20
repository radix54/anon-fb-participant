package anonfbparticipant

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestWASMHasNoDecryption builds the WebAssembly module as the Dockerfile
// does, but keeps the function names, and checks that no decryption code was
// linked in (D13): nothing that decapsulates ML-KEM-1024, opens an envelope,
// reads a key file or removes padding.
//
// The standard library's FIPS 140-3 self-test still links an ML-KEM-768
// decapsulation (crypto/internal/fips140/mlkem.kemDecaps), which runs once on
// fixed test vectors and cannot be given a key, so it is not checked here.
func TestWASMHasNoDecryption(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the WebAssembly module")
	}
	out := filepath.Join(t.TempDir(), "app.wasm")
	build := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/wasm") //nolint:gosec // this module's own build
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, msg)
	}
	bin, err := os.ReadFile(out) //nolint:gosec // the file this test just built
	if err != nil {
		t.Fatal(err)
	}
	// The names are present at all: the module encrypts.
	if !bytes.Contains(bin, []byte("github.com/radix54/crypto-envelope/kem.Seal")) {
		t.Fatal("kem.Seal is missing: the build has no function names to check")
	}
	for _, name := range []string{
		"crypto/internal/fips140/mlkem.kemDecaps1024",
		"crypto/mlkem.(*DecapsulationKey1024).Decapsulate",
		"crypto/mlkem.(*DecapsulationKey768).Decapsulate",
		"crypto/mlkem.NewDecapsulationKey1024",
		"github.com/radix54/crypto-envelope/kem.Open",
		"github.com/radix54/crypto-envelope/keyfile.Decode",
		"github.com/radix54/crypto-envelope/pad.Unpad",
	} {
		if bytes.Contains(bin, []byte(name)) {
			t.Errorf("the Participant module contains %s", name)
		}
	}
}
