//go:build unix

package sshagent

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"github.com/txchen/govault/internal/vaultcore/gen"
)

func TestCompositeKeysThroughAgent(t *testing.T) {
	for _, tc := range []struct{ name, algo string }{{"44", gen.AlgoMLDSA44Ed25519}, {"87", gen.AlgoMLDSA87P384}} {
		algo := tc.algo
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.sock")
			srv, err := Listen(path, func(_ context.Context, _ SignRequest) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })

			generated, err := gen.GenerateCompositeSSHKey(algo, "hybrid")
			if err != nil {
				t.Fatal(err)
			}
			if n := srv.SetKeys([]Key{{PrivateKey: generated.PrivateKey, Comment: "Hybrid"}}, false); n != 1 {
				t.Fatalf("SetKeys loaded %d keys, want 1", n)
			}
			conn, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			client := agent.NewClient(conn)
			keys, err := client.List()
			if err != nil || len(keys) != 1 {
				t.Fatalf("List = (%v, %v)", keys, err)
			}
			if keys[0].Type() != algo {
				t.Fatalf("listed type = %q, want %q", keys[0].Type(), algo)
			}
			data := []byte("challenge")
			sig, err := client.Sign(keys[0], data)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if sig.Format != algo {
				t.Fatalf("sig format = %q", sig.Format)
			}
			ck, err := gen.ParseOpenSSHPrivateKey(generated.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			defer ck.Wipe()
			if err := ck.Verify(data, sig); err != nil {
				t.Fatalf("composite Verify: %v", err)
			}
			srv.Clear()
			if _, err := client.Sign(keys[0], data); err == nil {
				t.Fatal("Sign after Clear succeeded")
			}
		})
	}
}
