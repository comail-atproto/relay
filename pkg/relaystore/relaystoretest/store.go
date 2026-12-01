// Package relaystoretest provides fast, isolated relaystore fixtures for tests
// outside the relaystore package.
package relaystoretest

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/relaytestdb"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

var preparedTemplate struct {
	sync.Once
	data []byte
	err  error
}

// New returns an isolated store cloned from a schema that was migrated once
// per test binary. The fixture opens Relay with a separate Accounts file so the
// schema-version and completion-marker guards run without rebuilding the
// database from an empty file for every test. Migration-specific tests continue
// to construct raw databases and exercise the complete migration path.
func New(t testing.TB) *relaystore.Store {
	t.Helper()
	return NewWithPIIKey(t, nil)
}

// NewWithPIIKey is New with the supplied PII encryption key.
func NewWithPIIKey(t testing.TB, key relaystore.PIIKey) *relaystore.Store {
	t.Helper()
	store, err := OpenWithOptions(t, key, relaystore.StoreOptions{})
	if err != nil {
		t.Fatalf("open relaystore test clone: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// Open returns a prepared store using the conventional (*Store, error) shape.
// It exists for legacy test helpers that already own Store.Close cleanup.
func Open(t testing.TB) (*relaystore.Store, error) {
	t.Helper()
	return OpenWithOptions(t, nil, relaystore.StoreOptions{})
}

// OpenWithOptions is Open with deployment settings; the caller owns Close.
func OpenWithOptions(t testing.TB, key relaystore.PIIKey, opts relaystore.StoreOptions) (*relaystore.Store, error) {
	t.Helper()
	data, err := templateBytes()
	if err != nil {
		return nil, fmt.Errorf("prepare template: %w", err)
	}

	path := filepath.Join(t.TempDir(), "relaystore.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return nil, fmt.Errorf("write clone: %w", err)
	}
	return OpenPathWithOptions(t, path, key, opts)
}

type fixture struct {
	db   *sql.DB
	key  relaystore.PIIKey
	mode relaystore.PIIMode
}

var fixtures sync.Map

func Accounts(store *relaystore.Store) *sql.DB {
	value, ok := fixtures.Load(store)
	if !ok {
		panic("Relay test store has no Accounts writer")
	}
	return value.(fixture).db
}

func OpenPath(t testing.TB, path string) (*relaystore.Store, error) {
	return OpenPathWithOptions(t, path, nil, relaystore.StoreOptions{})
}

func OpenPathWithPIIKey(t testing.TB, path string, key relaystore.PIIKey) (*relaystore.Store, error) {
	return OpenPathWithOptions(t, path, key, relaystore.StoreOptions{})
}

func OpenPathWithOptions(t testing.TB, path string, key relaystore.PIIKey, opts relaystore.StoreOptions) (*relaystore.Store, error) {
	t.Helper()
	if opts.AccountsDatabasePath == "" {
		opts.AccountsDatabasePath = relaytestdb.AccountsPath(t.TempDir(), path)
	}
	db, err := PrepareAccounts(opts.AccountsDatabasePath)
	if err != nil {
		return nil, err
	}
	store, err := relaystore.NewWithOptions(path, key, opts)
	if err != nil {
		if db != nil {
			_ = db.Close()
		}
		return nil, err
	}
	if db != nil {
		fixtures.Store(store, fixture{db, key, opts.PIIMode})
		t.Cleanup(func() {
			fixtures.Delete(store)
			_ = db.Close()
		})
	}
	return store, nil
}

func PrepareAccounts(path string) (*sql.DB, error) {
	return relaytestdb.OpenAccounts(path)
}

func templateBytes() ([]byte, error) {
	preparedTemplate.Do(func() {
		dir, err := os.MkdirTemp("", "comail-relaystore-template-")
		if err != nil {
			preparedTemplate.err = err
			return
		}
		defer os.RemoveAll(dir)

		path := filepath.Join(dir, "relaystore.db")
		if err := relaystore.InitializeDatabase(path); err != nil {
			preparedTemplate.err = fmt.Errorf("migrate template: %w", err)
			return
		}
		preparedTemplate.data, preparedTemplate.err = os.ReadFile(path)
	})
	return preparedTemplate.data, preparedTemplate.err
}
