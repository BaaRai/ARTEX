package db

import "testing"

func TestCallbackReceiptIsStatusOnCallbackPath(t *testing.T) {
	if !CallbackReceipt("https://target.example/callback", 201) {
		t.Fatal("201 on /callback is a receipt")
	}
	if CallbackReceipt("https://target.example/callback", 200) {
		t.Fatal("200 on /callback is not a receipt status")
	}
	if CallbackReceipt("https://target.example/users", 201) {
		t.Fatal("201 on an ordinary path is not a callback receipt")
	}
	if got := ResponseStatus(0, "HTTP/1.1 202 Accepted\n"); got != 202 {
		t.Fatalf("header status = %d, want 202", got)
	}
}
