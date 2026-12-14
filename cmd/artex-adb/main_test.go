package main

import "testing"

func TestValidSerial(t *testing.T) {
	for _, ok := range []string{"emulator-5554", "192.168.1.50:5555", "R58M123ABC"} {
		if !validSerial(ok) {
			t.Errorf("validSerial(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "emulator 5554", "dev;1", "dev\n"} {
		if validSerial(bad) {
			t.Errorf("validSerial(%q) = true", bad)
		}
	}
}

func TestIsInfoCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"version"}, {"--version"}, {"help"}, {"-h"}, {"--help"}} {
		if !isInfoCommand(args) {
			t.Errorf("isInfoCommand(%v) = false", args)
		}
	}
	for _, args := range [][]string{{"devices"}, {"shell"}, {"-s", "dev-1", "shell"}} {
		if isInfoCommand(args) {
			t.Errorf("isInfoCommand(%v) = true", args)
		}
	}
}

func TestSetEnv(t *testing.T) {
	env := []string{"HOME=/home/exec", "ADB_SERVER_SOCKET=tcp:old:1", "PATH=/usr/bin"}
	env = setEnv(env, "ADB_SERVER_SOCKET", "tcp:127.0.0.1:5037")
	count := 0
	for _, kv := range env {
		if kv == "ADB_SERVER_SOCKET=tcp:127.0.0.1:5037" {
			count++
		}
		if kv == "ADB_SERVER_SOCKET=tcp:old:1" {
			t.Fatal("old ADB_SERVER_SOCKET kept")
		}
	}
	if count != 1 {
		t.Fatalf("ADB_SERVER_SOCKET entries = %d in %v", count, env)
	}
	env = setEnv(env, "ARTEX_ADB_SERIAL", "dev-1")
	found := false
	for _, kv := range env {
		if kv == "ARTEX_ADB_SERIAL=dev-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing appended var: %v", env)
	}
}
