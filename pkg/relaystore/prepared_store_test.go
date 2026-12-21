package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/comail-atproto/comail-relay/internal/relaytestdb"
)

type testStoreTemplate struct {
	sync.Once
	data []byte
	err  error
}

var localPreparedTemplate, legacyPreparedTemplate testStoreTemplate

func preparedTestStore(t testing.TB, key PIIKey) *Store {
	t.Helper()
	data, err := localPreparedTemplate.load(InitializeDatabase)
	if err != nil {
		t.Fatalf("prepare relaystore test template: %v", err)
	}
	path := filepath.Join(t.TempDir(), "relaystore.db")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write relaystore test clone: %v", err)
	}
	return openSplitTestStore(t, path, key, StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
}

func openSplitTestStore(t testing.TB, path string, key PIIKey, opts StoreOptions) *Store {
	t.Helper()
	opts.AccountsDatabasePath = path + ".accounts"
	accounts, err := relaytestdb.OpenAccounts(opts.AccountsDatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewWithOptions(path, key, opts)
	if err != nil {
		_ = accounts.Close()
		t.Fatalf("open split relaystore fixture: %v", err)
	}
	accountFixtures.Store(store, accounts)
	t.Cleanup(func() {
		accountFixtures.Delete(store)
		_ = store.Close()
		_ = accounts.Close()
	})
	return store
}

// legacyPreparedTestStore clones the v23 fixture for tests that still seed
// Accounts rows in the same file as Relay rows.
func legacyPreparedTestStore(t testing.TB, key PIIKey) *Store {
	t.Helper()
	data, err := legacyPreparedTemplate.load(func(path string) error {
		store, err := newLegacyTestStore(t, path)
		if err != nil {
			return err
		}
		return store.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := connectRelayDatabase(path, key, StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := sql.Open("sqlite", withSQLitePragmas(path, "busy_timeout(250)", "query_only(ON)"))
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	store.accountsDB = accounts
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func (template *testStoreTemplate) load(initialize func(string) error) ([]byte, error) {
	template.Do(func() {
		dir, err := os.MkdirTemp("", "comail-relaystore-template-")
		if err != nil {
			template.err = err
			return
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "relaystore.db")
		if err := initialize(path); err != nil {
			template.err = fmt.Errorf("migrate template: %w", err)
			return
		}
		template.data, template.err = os.ReadFile(path)
	})
	return template.data, template.err
}

var accountFixtures sync.Map

func (s *Store) accountFixture() *sql.DB {
	if accounts, ok := accountFixtures.Load(s); ok {
		return accounts.(*sql.DB)
	}
	return s.db
}

func newLegacyTestStore(t testing.TB, dsn string) (*Store, error) {
	return newLegacyTestStoreWithOptions(t, dsn, nil, StoreOptions{})
}

func newLegacyTestStoreWithOptions(t testing.TB, dsn string, key PIIKey, opts StoreOptions) (*Store, error) {
	t.Helper()
	if strings.Contains(dsn, ":memory:") {
		dsn = filepath.Join(t.TempDir(), "legacy.db")
	}
	path := dsn
	if strings.HasPrefix(dsn, "file:") {
		uri, err := url.Parse(dsn)
		if err != nil {
			return nil, err
		}
		path = uri.Path
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		db, err := relaytestdb.OpenLegacyAccountSource(path)
		if err != nil {
			return nil, err
		}
		err = relaytestdb.PrepareLegacyReads(db)
		closeErr := db.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	} else if err != nil {
		return nil, err
	}
	s, err := connectRelayDatabase(dsn, key, opts)
	if err != nil {
		return nil, err
	}
	accounts, err := sql.Open("sqlite", withSQLitePragmas(dsn, "busy_timeout(250)", "query_only(ON)"))
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.accountsDB = accounts
	if err := s.migrateInboxSendingPauses(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateInboxDomainClaims(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateDKIMRotationColumns(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateHostedMessageColumns(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateApplicationBounces(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateComplaintDeliveries(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateSendingSafetyAges(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migrateCreditBilling(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.migratePDSAccounting(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) beginAccountWrite(ctx context.Context) (*sql.Tx, error) {
	return s.accountFixture().BeginTx(ctx, nil)
}

func (s *Store) execAccountWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.accountFixture().ExecContext(ctx, query, args...)
}

func (s *Store) fixtureMailExec(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	if s.accountFixture() == s.db {
		return tx.ExecContext(ctx, query, args...)
	}
	return s.db.ExecContext(ctx, query, args...)
}
