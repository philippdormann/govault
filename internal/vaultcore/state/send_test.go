package state_test

import (
	"context"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/fakeserver"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func sendTestService(t *testing.T) (*state.Service, *fakeserver.Server) {
	t.Helper()
	srv := fakeserver.New()
	t.Cleanup(srv.Close)
	svc, err := state.NewService(state.ServiceConfig{Store: store.NewFileStore(t.TempDir()), Secrets: memSecrets{}, DeviceID: "dev", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Login(context.Background(), state.LoginRequest{ServerURL: srv.URL(), Email: fakeserver.Email, MasterPassword: []byte(fakeserver.Password)}); err != nil {
		t.Fatal(err)
	}
	return svc, srv
}

func urlKey(t *testing.T, url string) (accessID, key string) {
	t.Helper()
	idx := strings.Index(url, "/#/send/")
	if idx < 0 {
		t.Fatalf("url %q has no send fragment", url)
	}
	rest := url[idx+len("/#/send/"):]
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		t.Fatalf("url %q", url)
	}
	return parts[0], parts[1]
}

func TestTextSendRoundTrip(t *testing.T) {
	svc, _ := sendTestService(t)
	ctx := context.Background()
	view, err := svc.CreateTextSend(ctx, state.SendCreate{Name: "Note", Text: "the secret text", Hidden: true})
	if err != nil {
		t.Fatal(err)
	}
	if view.Name != "Note" || view.Text != "the secret text" || !view.Hidden {
		t.Fatalf("view = %+v", view)
	}
	if !strings.Contains(view.URL, "/#/send/") {
		t.Fatalf("url = %q", view.URL)
	}
	list, err := svc.ListSends(ctx)
	if err != nil || len(list) != 1 || list[0].Text != "the secret text" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	accessID, key := urlKey(t, view.URL)
	got, err := svc.ReceiveSend(ctx, accessID, key, "")
	if err != nil || got.Text != "the secret text" {
		t.Fatalf("receive = %+v, %v", got, err)
	}
	if err := svc.SetSendDisabled(ctx, view.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReceiveSend(ctx, accessID, key, ""); err == nil {
		t.Fatal("disabled send still received")
	}
	if err := svc.SetSendDisabled(ctx, view.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReceiveSend(ctx, accessID, key, ""); err != nil {
		t.Fatalf("reactivated send refused: %v", err)
	}
	if err := svc.DeleteSend(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	list, err = svc.ListSends(ctx)
	if err != nil || len(list) != 0 {
		t.Fatalf("after delete list = %+v, %v", list, err)
	}
}

func TestPasswordSendRoundTrip(t *testing.T) {
	svc, _ := sendTestService(t)
	ctx := context.Background()
	view, err := svc.CreateTextSend(ctx, state.SendCreate{Name: "Locked", Text: "pw text", Password: "open-sesame"})
	if err != nil {
		t.Fatal(err)
	}
	if !view.HasPassword {
		t.Fatal("view reports no password")
	}
	accessID, key := urlKey(t, view.URL)
	if _, err := svc.ReceiveSend(ctx, accessID, key, ""); err == nil {
		t.Fatal("missing password received")
	}
	if _, err := svc.ReceiveSend(ctx, accessID, key, "wrong"); err == nil {
		t.Fatal("wrong password received")
	}
	got, err := svc.ReceiveSend(ctx, accessID, key, "open-sesame")
	if err != nil || got.Text != "pw text" {
		t.Fatalf("receive = %+v, %v", got, err)
	}
	if err := svc.RemoveSendPassword(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReceiveSend(ctx, accessID, key, ""); err != nil {
		t.Fatalf("password-free receive refused: %v", err)
	}
}

func TestFileSendRoundTrip(t *testing.T) {
	svc, _ := sendTestService(t)
	ctx := context.Background()
	view, err := svc.CreateFileSend(ctx, state.SendCreate{Name: "File", FileName: "notes.txt", Data: []byte("file body bytes")})
	if err != nil {
		t.Fatal(err)
	}
	if view.FileName != "notes.txt" {
		t.Fatalf("file name = %q (view %+v)", view.FileName, view)
	}
	accessID, key := urlKey(t, view.URL)
	got, err := svc.ReceiveSend(ctx, accessID, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.FileName != "notes.txt" || string(got.Data) != "file body bytes" {
		t.Fatalf("received = %q %q", got.FileName, got.Data)
	}
}
