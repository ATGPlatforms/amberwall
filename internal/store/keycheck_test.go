package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

// sealedSetting is seedDatabase's extra for a setting sealed under key, as
// SetSecret seals it.
func sealedSetting(t *testing.T, key []byte, name, value string) string {
	t.Helper()
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.SealAs("settings:"+name, value)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`INSERT INTO settings (key, value) VALUES ('%s', '%s')`, name, enc)
}

// The two master keys of the key-check tests: the one each database is made
// with, and another.
var (
	madeWithKey = make([]byte, 32)
	anotherKey  = bytes.Repeat([]byte{0xab}, 32)
)

// wrongKeyDatabases are the two databases a wrong key meets: one that holds
// the check value, and one from before the check that holds a sealed value.
// The second has no store.cipher_version row, so an Open that went on would
// write one.
var wrongKeyDatabases = []struct {
	name string
	seed func(t *testing.T, dir string)
}{
	{"a database that holds the check value", func(t *testing.T, dir string) {
		st, err := Open(context.Background(), dir, madeWithKey)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
	}},
	{"a database from before the check, holding a sealed value", func(t *testing.T, dir string) {
		seedDatabase(t, dir, len(migrations), sealedSetting(t, madeWithKey, "router.password", "the-real-one"))
	}},
}

// TestAWrongKeyIsRefusedAndTheDatabaseIsUnchanged is O8's key check (launch-
// safety spec). Open went on with any key: reencryptV2 skipped every value
// that did not open, and Amberwall started with each one unreadable. A key
// the database was not made with is now refused before anything is written.
func TestAWrongKeyIsRefusedAndTheDatabaseIsUnchanged(t *testing.T) {
	for _, tc := range wrongKeyDatabases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.seed(t, dir)
			db := filepath.Join(dir, "amberwall.db")
			before := fileHash(t, db)
			st, err := Open(context.Background(), dir, anotherKey)
			if err == nil {
				_ = st.Close()
				t.Error("Open opened the database with a key it was not made with")
			}
			if after := fileHash(t, db); after != before {
				t.Errorf("the database file changed: SHA-256 %s before Open, %s after", before, after)
			}
		})
	}
}

// TestTheKeyCheckIsWrittenAndOpensWithTheKey is O8's check value: Open seals
// store.key_check under its key in a new database, and in an existing one on
// its first open, whether or not the database holds a sealed value to try
// first. The same key opens the database again.
func TestTheKeyCheckIsWrittenAndOpensWithTheKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(t *testing.T, dir string)
	}{
		{"a new database", func(*testing.T, string) {}},
		{"a database from before the check, holding a sealed value", func(t *testing.T, dir string) {
			seedDatabase(t, dir, len(migrations), sealedSetting(t, madeWithKey, "router.password", "the-real-one"))
		}},
		{"a database from before the check, with nothing sealed", func(t *testing.T, dir string) {
			seedDatabase(t, dir, len(migrations))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.seed(t, dir)
			st, err := Open(context.Background(), dir, madeWithKey)
			if err != nil {
				t.Fatal(err)
			}
			enc, ok, err := st.Settings.Get(context.Background(), "store.key_check")
			_ = st.Close()
			if err != nil || !ok {
				t.Fatalf("store.key_check = %q (found %v, %v), want a sealed value", enc, ok, err)
			}
			c, err := NewCipher(madeWithKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.OpenAs("settings:store.key_check", enc); err != nil {
				t.Errorf("store.key_check does not open with the key: %v", err)
			}
			again, err := Open(context.Background(), dir, madeWithKey)
			if err != nil {
				t.Fatalf("a second Open with the same key = %v", err)
			}
			_ = again.Close()
		})
	}
}

// TestAWrongKeyIsErrKeyMismatch is the refusal O8's key check returns, so
// serve and restore can say it in the spec's words.
func TestAWrongKeyIsErrKeyMismatch(t *testing.T) {
	for _, tc := range wrongKeyDatabases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.seed(t, dir)
			st, err := Open(context.Background(), dir, anotherKey)
			if err == nil {
				_ = st.Close()
			}
			if !errors.Is(err, ErrKeyMismatch) {
				t.Errorf("Open = %v, want ErrKeyMismatch", err)
			}
		})
	}
}
