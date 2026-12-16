package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSendCommands(t *testing.T) {
	g := newGV(t)
	g.login()
	out := g.mustRun("send", "create", "--text", "hello send", "--name", "Greeting")
	var created struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
		Text *struct {
			Text string `json:"text"`
		} `json:"text"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatalf("create output %q: %v", out, err)
	}
	if created.ID == "" || created.Name != "Greeting" || created.Text == nil || created.Text.Text != "hello send" {
		t.Fatalf("created = %+v", created)
	}
	if !strings.Contains(created.URL, "/#/send/") {
		t.Fatalf("url = %q", created.URL)
	}
	list := g.mustRun("send", "list")
	if !strings.Contains(list, "hello send") {
		t.Fatalf("list = %q", list)
	}
	if got := g.mustRun("receive", created.URL); got != "hello send" {
		t.Fatalf("receive = %q", got)
	}
	// Password-protected send.
	g.env["SENDPW"] = "pw123"
	out = g.mustRun("send", "create", "--text", "locked text", "--passwordenv", "SENDPW")
	var locked struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(out), &locked); err != nil {
		t.Fatal(err)
	}
	if r := g.run("receive", locked.URL); r.code != 1 || !strings.Contains(r.err, "needs a password") {
		t.Fatalf("receive without password = %+v", r)
	}
	if got := g.mustRun("receive", locked.URL, "--passwordenv", "SENDPW"); got != "locked text" {
		t.Fatalf("receive with password = %q", got)
	}
	// File send to a file.
	src := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(src, []byte("file bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = g.mustRun("send", "create", "--file", src)
	var fileSend struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(out), &fileSend); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "got.txt")
	g.mustRun("receive", fileSend.URL, "--output", dst)
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "file bytes" {
		t.Fatalf("received file = %q, %v", data, err)
	}
	// Delete and confirm it is gone.
	g.mustRun("send", "delete", created.ID)
	rest := g.mustRun("send", "list")
	if strings.Contains(rest, "hello send") {
		t.Fatalf("deleted send still listed: %q", rest)
	}
	if r := g.run("send", "bogus"); r.code != 1 || !strings.HasPrefix(r.err, "`send`") {
		t.Fatalf("bogus subcommand = %+v", r)
	}
}
