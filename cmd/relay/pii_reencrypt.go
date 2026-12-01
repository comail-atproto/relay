// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func runPIIReencryptIfRequested() bool {
	args := os.Args[1:]
	if len(args) < 2 || args[0] != "admin" || args[1] != "reencrypt-pii" {
		return false
	}
	os.Exit(runReencryptPII(args[2:], os.Stdout, os.Stderr))
	return true
}

func runReencryptPII(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("admin reencrypt-pii", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("db", "", "Existing private relay SQLite database")
	limit := flags.Int("batch-size", 100, "Maximum rows in one batch (1–500)")
	target := flags.String("target", "", "Target format: bound or legacy")
	apply := flags.Bool("apply", false, "Commit the batch; defaults to validation only")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" || *limit < 1 || *limit > 500 || (*target != "bound" && *target != "legacy") {
		fmt.Fprintln(stderr, "an existing database, target and batch size from 1 to 500 are required")
		return exitUsage
	}
	info, err := os.Lstat(*path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		fmt.Fprintln(stderr, "database must be an existing private regular file")
		return exitDBError
	}
	key, err := hex.DecodeString(os.Getenv("RELAY_PII_KEY"))
	if err != nil || len(key) != 32 {
		fmt.Fprintln(stderr, "a valid RELAY_PII_KEY is required")
		return exitDBError
	}
	defer clear(key)
	absolute, err := filepath.Abs(*path)
	if err != nil {
		fmt.Fprintln(stderr, "cannot resolve the database")
		return exitDBError
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = url.Values{"mode": {"rw"}, "_pragma": {"busy_timeout(5000)", "foreign_keys(ON)"}}.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		fmt.Fprintln(stderr, "cannot open the existing database")
		return exitDBError
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fmt.Fprintln(stderr, "Writer shutdown is not verified; stop all Relay writers and revalidate remaining=0 before restarting.")
	result, err := relaystore.ReencryptPIIBatch(ctx, db, relaystore.PIIKey(key), *target, *limit, *apply)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitDBError
	}
	if json.NewEncoder(stdout).Encode(result) != nil {
		return exitDBError
	}
	return 0
}
