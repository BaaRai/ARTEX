package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Row-bound AAD: ciphertext transplanted from another keyring row (same
// profile or a different one) must fail authentication instead of
// decrypting to a valid key for the wrong profile.
func TestProfileKeyCiphertextTransplantFails(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-transplant" + sfx, Format: "openai", Model: "m", APIKey: "legacy"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, pid) })
	k1, err := d.CreateProfileKey(pid, "one", "sk-victim-key-1111")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := d.CreateProfileKey(pid, "two", "sk-attacker-key-2222")
	if err != nil {
		t.Fatal(err)
	}
	// Sanity: both decrypt under their own row AAD.
	if keys, err := d.ProfileAPIKeys(pid); err != nil || len(keys) != 2 {
		t.Fatalf("ProfileAPIKeys before swap = %v (%v)", keys, err)
	}
	var c1, c2 string
	if err := d.QueryRow(`SELECT api_key FROM llm_profile_keys WHERE id=$1`, k1.ID).Scan(&c1); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT api_key FROM llm_profile_keys WHERE id=$1`, k2.ID).Scan(&c2); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE llm_profile_keys SET api_key=$1 WHERE id=$2`, c2, k1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.EffectiveProfileKeys(pid); err == nil {
		t.Fatal("transplanted ciphertext decrypted under the wrong row AAD")
	}
	// Restore and confirm the row opens again.
	if _, err := d.Exec(`UPDATE llm_profile_keys SET api_key=$1 WHERE id=$2`, c1, k1.ID); err != nil {
		t.Fatal(err)
	}
	if keys, err := d.ProfileAPIKeys(pid); err != nil || len(keys) != 2 || keys[0] != "sk-victim-key-1111" {
		t.Fatalf("after restore keys = %v (%v)", keys, err)
	}
}

// The keyring: a profile with a legacy api_key falls back to it while the
// keyring is empty; once keyring rows exist the enabled rows (in creation
// order) are the effective keys and the legacy key is no longer used — even
// when every row is disabled. Secrets are sealed at rest and masked rows
// never carry them.
func TestProfileKeyringLegacyFallbackAndEffective(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	pid, err := d.SaveProfile(&LLMProfile{
		Name: "t-keyring" + sfx, Format: "openai", Model: "m", APIKey: "legacy-secret-9999",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, pid) }) // keyring rows cascade

	// Blank api_key on update keeps the stored legacy key (unchanged legacy
	// behavior), and with an empty keyring it is the effective key.
	got, err := d.ProfileByID(pid)
	if err != nil || got == nil {
		t.Fatalf("ProfileByID: %v %v", got, err)
	}
	got.APIKey = ""
	if _, err := d.SaveProfile(got); err != nil {
		t.Fatal(err)
	}
	keys, err := d.ProfileAPIKeys(pid)
	if err != nil || len(keys) != 1 || keys[0] != "legacy-secret-9999" {
		t.Fatalf("legacy fallback = %v (%v), want the legacy key", keys, err)
	}

	// Missing profile / blank key errors.
	if _, err := d.CreateProfileKey(pid, "", "  "); !errors.Is(err, ErrLLMProfileKeyEmpty) {
		t.Fatalf("blank key error = %v, want ErrLLMProfileKeyEmpty", err)
	}
	if _, err := d.CreateProfileKey(pid+987654321, "", "sk-x"); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("missing profile error = %v, want ErrLLMProfileNotFound", err)
	}
	if _, err := d.ProfileAPIKeys(pid + 987654321); !errors.Is(err, ErrLLMProfileNotFound) {
		t.Fatalf("ProfileAPIKeys missing profile error = %v, want ErrLLMProfileNotFound", err)
	}

	k1, err := d.CreateProfileKey(pid, "", "sk-firstkey-1111")
	if err != nil {
		t.Fatal(err)
	}
	if k1.Label != "Key 1" || k1.APIKeyHint != "…1111" || k1.APIKey != "" || !k1.Enabled {
		t.Fatalf("created key 1 = %+v, want label Key 1, hint …1111, masked, enabled", k1)
	}
	k2, err := d.CreateProfileKey(pid, "second", "sk-secondkey-2222")
	if err != nil {
		t.Fatal(err)
	}
	if k2.Label != "second" || k2.APIKeyHint != "…2222" {
		t.Fatalf("created key 2 = %+v", k2)
	}

	// Sealed at rest: the raw column holds ciphertext, never the plaintext.
	var raw string
	if err := d.QueryRow(`SELECT api_key FROM llm_profile_keys WHERE id=$1`, k1.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(raw) || strings.Contains(raw, "sk-firstkey-1111") {
		t.Fatalf("keyring secret not sealed at rest: %q", raw)
	}

	// Masked listing: order, hints, no secrets; a marshaled profile leaks none.
	list, err := d.ListProfileKeys(pid)
	if err != nil || len(list) != 2 || list[0].ID != k1.ID || list[1].ID != k2.ID {
		t.Fatalf("ListProfileKeys = %+v (%v)", list, err)
	}
	for _, k := range list {
		if k.APIKey != "" {
			t.Fatalf("masked row carries a secret: %+v", k)
		}
	}
	prof, err := d.ProfileByID(pid)
	if err != nil || prof == nil || len(prof.APIKeys) != 2 {
		t.Fatalf("profile keyring = %v (%v)", prof, err)
	}
	if b, _ := json.Marshal(prof); strings.Contains(string(b), "sk-firstkey-1111") || strings.Contains(string(b), "sk-secondkey-2222") || strings.Contains(string(b), "legacy-secret-9999") {
		t.Fatalf("profile JSON leaked a secret: %s", b)
	}

	// Effective keys: enabled keyring rows only, legacy key superseded.
	keys, err = d.ProfileAPIKeys(pid)
	if err != nil || len(keys) != 2 || keys[0] != "sk-firstkey-1111" || keys[1] != "sk-secondkey-2222" {
		t.Fatalf("effective keys = %v (%v)", keys, err)
	}
	eff, err := d.EffectiveProfileKeys(pid)
	if err != nil || len(eff) != 2 || eff[0].APIKey != "sk-firstkey-1111" || eff[1].APIKey != "sk-secondkey-2222" {
		t.Fatalf("EffectiveProfileKeys = %+v (%v), want decrypted secrets in order", eff, err)
	}
	byID, err := d.ProfileKeyByID(pid, k2.ID)
	if err != nil || byID == nil || byID.APIKey != "sk-secondkey-2222" {
		t.Fatalf("ProfileKeyByID = %+v (%v)", byID, err)
	}
	if none, err := d.ProfileKeyByID(pid, k2.ID+555); err != nil || none != nil {
		t.Fatalf("ProfileKeyByID missing = %+v (%v), want nil,nil", none, err)
	}

	// Disabling shrinks the effective set; disabling all yields none (no
	// legacy fallback once keyring rows exist).
	off := false
	if _, err := d.UpdateProfileKey(pid, k1.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	if keys, _ = d.ProfileAPIKeys(pid); len(keys) != 1 || keys[0] != "sk-secondkey-2222" {
		t.Fatalf("after disabling key 1: %v", keys)
	}
	if _, err := d.UpdateProfileKey(pid, k2.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	if keys, _ = d.ProfileAPIKeys(pid); len(keys) != 0 {
		t.Fatalf("all disabled must have no effective keys (no legacy fallback), got %v", keys)
	}
	if eff, _ = d.EffectiveProfileKeys(pid); len(eff) != 0 {
		t.Fatalf("all disabled EffectiveProfileKeys = %+v", eff)
	}
	if _, err := d.UpdateProfileKey(pid, k2.ID+555, nil, &off); !errors.Is(err, ErrLLMProfileKeyNotFound) {
		t.Fatalf("update missing key error = %v, want ErrLLMProfileKeyNotFound", err)
	}

	// Delete, then deleting again is a not-found.
	if err := d.DeleteProfileKey(pid, k1.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfileKey(pid, k1.ID); !errors.Is(err, ErrLLMProfileKeyNotFound) {
		t.Fatalf("re-delete error = %v, want ErrLLMProfileKeyNotFound", err)
	}
	if list, _ = d.ListProfileKeys(pid); len(list) != 1 || list[0].ID != k2.ID {
		t.Fatalf("after delete list = %+v", list)
	}
}

// Rotation state: Fail counts and cools down, Touch stamps last_used_at,
// Reset clears failures/cooldown, and a keyring-only profile enters the pool
// (leaves it again when its only key is disabled).
func TestLLMProfileKeyTouchFailReset(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	sfx := fmt.Sprintf("-%d", time.Now().UnixNano())
	pid, err := d.SaveProfile(&LLMProfile{
		Name: "t-keystate" + sfx, Format: "openai", Model: "m", // no legacy key
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteTestProfile(t, d, pid) })

	k, err := d.CreateProfileKey(pid, "", "sk-touchkey-7777")
	if err != nil {
		t.Fatal(err)
	}

	inPool := func() bool {
		pool, err := d.PoolProfiles()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pool {
			if p.ID == pid {
				return true
			}
		}
		return false
	}
	if keys, _ := d.ProfileAPIKeys(pid); len(keys) != 1 || keys[0] != "sk-touchkey-7777" {
		t.Fatalf("keyring-only effective keys = %v", keys)
	}
	if !inPool() {
		t.Fatal("keyring-only profile must enter the pool")
	}

	cooldown := time.Now().Add(10 * time.Minute)
	if err := d.FailLLMKey(k.ID, cooldown); err != nil {
		t.Fatal(err)
	}
	if err := d.FailLLMKey(k.ID, cooldown); err != nil {
		t.Fatal(err)
	}
	one := func() *LLMProfileKey {
		list, err := d.ListProfileKeys(pid)
		if err != nil || len(list) != 1 {
			t.Fatalf("list = %+v (%v)", list, err)
		}
		return list[0]
	}
	row := one()
	if row.FailCount != 2 || row.CooldownUntil == nil || time.Until(*row.CooldownUntil) <= 0 {
		t.Fatalf("after failures: %+v", row)
	}
	if err := d.TouchLLMKey(k.ID); err != nil {
		t.Fatal(err)
	}
	if row = one(); row.LastUsedAt == nil {
		t.Fatalf("TouchLLMKey did not stamp last_used_at: %+v", row)
	}
	if err := d.ResetLLMKeyFailures(k.ID); err != nil {
		t.Fatal(err)
	}
	if row = one(); row.FailCount != 0 || row.CooldownUntil != nil || row.LastUsedAt == nil {
		t.Fatalf("after reset: %+v, want fail_count 0, no cooldown, last_used kept", row)
	}

	// id<=0 (legacy sentinel) is a no-op; a missing positive id is an error.
	if err := d.TouchLLMKey(0); err != nil {
		t.Fatalf("TouchLLMKey(0) = %v, want nil", err)
	}
	if err := d.FailLLMKey(0, cooldown); err != nil {
		t.Fatalf("FailLLMKey(0) = %v, want nil", err)
	}
	if err := d.ResetLLMKeyFailures(0); err != nil {
		t.Fatalf("ResetLLMKeyFailures(0) = %v, want nil", err)
	}
	if err := d.TouchLLMKey(k.ID + 987654); !errors.Is(err, ErrLLMProfileKeyNotFound) {
		t.Fatalf("Touch missing = %v, want ErrLLMProfileKeyNotFound", err)
	}

	off := false
	if _, err := d.UpdateProfileKey(pid, k.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	if inPool() {
		t.Fatal("profile whose only key is disabled must leave the pool")
	}
}
