package main

import (
	"path/filepath"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/pgpagent"
)

type gpgAgentHost struct {
	path string

	mu  sync.Mutex
	srv *pgpagent.Server
}

// newGPGAgentHost returns nil where GnuPG clients do not use a Unix
// socket agent. A nil host does nothing.
func newGPGAgentHost(goos, dataDir string) *gpgAgentHost {
	if goos == "windows" {
		return nil
	}
	return &gpgAgentHost{path: filepath.Join(dataDir, "gpg-agent.sock")}
}

func (h *gpgAgentHost) SocketPath() string { return h.path }

func (h *gpgAgentHost) Start(confirm pgpagent.ConfirmUse) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		return nil
	}
	srv, err := pgpagent.Listen(h.path, confirm)
	if err != nil {
		return err
	}
	h.srv = srv
	return nil
}

func (h *gpgAgentHost) Stop() {
	if h == nil {
		return
	}
	h.mu.Lock()
	srv := h.srv
	h.srv = nil
	h.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func (h *gpgAgentHost) SetKeys(keys []pgpagent.Key, followVault bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.SetKeys(keys, followVault)
	}
}

func (h *gpgAgentHost) Clear() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Clear()
	}
}

func (h *gpgAgentHost) Lock() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Lock()
	}
}
