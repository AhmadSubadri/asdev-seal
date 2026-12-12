package seal

import "testing"

func TestSealUnsealAndContext(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Key: key, KeyID: "k1"})
	if err != nil {
		t.Fatal(err)
	}

	token, err := s.Seal("3201012345670001", SealOptions{Context: "residents.nik:42"})
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(token) {
		t.Fatalf("expected valid sealed token, got %s", token)
	}

	plain, err := s.Unseal(token, UnsealOptions{Context: "residents.nik:42"})
	if err != nil {
		t.Fatal(err)
	}
	if plain != "3201012345670001" {
		t.Fatalf("unexpected plaintext: %s", plain)
	}

	if _, err := s.Unseal(token, UnsealOptions{Context: "residents.nik:99"}); err == nil {
		t.Fatal("expected decryption failure for mismatched context")
	}
}

func TestRotationAndBlindIndex(t *testing.T) {
	k1, _ := GenerateKey()
	k2, _ := GenerateKey()

	oldSeal, _ := New(Config{Key: k1, KeyID: "k1"})
	token, _ := oldSeal.Seal("secret-data", SealOptions{Context: "row:1"})

	newSeal, _ := New(Config{
		Key:          k2,
		KeyID:        "k2",
		PreviousKeys: map[string]string{"k1": k1},
	})
	if !newSeal.NeedsRotation(token) {
		t.Fatal("expected token to need rotation")
	}
	rotated, err := newSeal.Rotate(token, SealOptions{Context: "row:1"})
	if err != nil {
		t.Fatal(err)
	}
	if newSeal.NeedsRotation(rotated) {
		t.Fatal("expected rotated token not to need rotation")
	}

	idx1 := newSeal.BlindIndex("  3201012345670001  ")
	idx2 := newSeal.BlindIndex("3201012345670001")
	if idx1 != idx2 || len(idx1) != 64 {
		t.Fatalf("blind index mismatch: %s vs %s", idx1, idx2)
	}
}

func TestHashAndVerifySecret(t *testing.T) {
	hashed, err := HashSecret("SuperSecret#2026", 100_000)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySecret("SuperSecret#2026", hashed) {
		t.Fatal("expected secret verification to succeed")
	}
	if VerifySecret("WrongPassword", hashed) {
		t.Fatal("expected wrong password to fail")
	}
}
