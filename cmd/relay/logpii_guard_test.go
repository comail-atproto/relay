// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Scan stdlib log.Printf-family calls for raw recipient and forward_to values. The
// send-path canary covers contact_email at runtime; this AST check also
// checks recipient and forwarding fields at log sites. Accept loghash calls
// or identifiers ending in Redacted or Hash. Review to and from fields
// separately because they can hold operator constants rather than member data.
// Use loghash.Recipient to retain a recipient domain or loghash.Member to
// hide a member contact domain; justify any exception.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// These fields always contain addresses that require redaction.
var alwaysPIIKeys = []string{"recipient=", "forward_to="}

// Check operator identities in Sentinel admin logs separately; actor fields
// elsewhere may hold non-identity labels.
var operatorPIIKeys = []string{"actor=", "created_by=", "acted_by=", "acked_by="}

func TestNoRawRecipientOrForwardInLogs(t *testing.T) {
	root := moduleRoot(t)
	if source := os.Getenv("COMAIL_SOURCE_CONTRACT_ROOT"); source != "" {
		root = source
	}
	var violations []string

	subdirs := []string{"cmd", "internal", "pkg"}
	for _, sub := range subdirs {
		base := filepath.Join(root, sub)
		err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			violations = append(violations, scanFileForKeys(t, path, alwaysPIIKeys)...)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("raw recipient/forward_to logged without loghash redaction (%d site(s)):\n  %s\n\n"+
			"Wrap the address in loghash.Recipient (keep domain) or loghash.Member (hide domain). "+
			"See cmd/relay/logpii_guard_test.go for the rationale.",
			len(violations), strings.Join(violations, "\n  "))
	}
}

func TestNoRawSentinelOperatorIdentityInLogs(t *testing.T) {
	root := moduleRoot(t)
	if source := os.Getenv("COMAIL_SOURCE_CONTRACT_ROOT"); source != "" {
		root = source
	}
	var violations []string
	base := filepath.Join(root, "cmd", "relay")
	err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		name := filepath.Base(path)
		if info.IsDir() || !strings.HasPrefix(name, "sentinel_admin") ||
			!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		violations = append(violations, scanFileForKeys(t, path, operatorPIIKeys)...)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", base, err)
	}
	if len(violations) > 0 {
		t.Fatalf("raw Sentinel operator identity logged without loghash redaction (%d site(s)):\n  %s\n\n"+
			"Wrap actor/created_by/acted_by/acked_by values in loghash.ForLog.",
			len(violations), strings.Join(violations, "\n  "))
	}
}

func scanFileForKeys(t *testing.T, path string, keys []string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isLogPrintfFamily(call) || len(call.Args) == 0 {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		format, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		for _, key := range keys {
			for _, pctPos := range verbPositionsAfterKey(format, key) {
				argIdx := 1 + operandsBefore(format, pctPos) // +1: Args[0] is the format
				if argIdx >= len(call.Args) {
					continue // arg-count mismatch (variadic/spread) — can't analyze
				}
				if !isRedactedArg(call.Args[argIdx]) {
					pos := fset.Position(call.Pos())
					out = append(out, pos.String()+" ("+strings.TrimSuffix(key, "=")+")")
				}
			}
		}
		return true
	})
	return out
}

func isLogPrintfFamily(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	if !ok || x.Name != "log" {
		return false
	}
	switch sel.Sel.Name {
	case "Printf", "Fatalf", "Panicf":
		return true
	}
	return false
}

// Accept loghash calls or the established precomputed-redaction names.
func isRedactedArg(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "loghash" {
				return true
			}
		}
	case *ast.Ident:
		n := strings.ToLower(v.Name)
		if strings.HasSuffix(n, "redacted") || strings.HasSuffix(n, "hash") {
			return true
		}
	}
	return false
}

// Find percent signs immediately after a key, such as recipient=%.
func verbPositionsAfterKey(format, key string) []int {
	var positions []int
	from := 0
	for {
		i := strings.Index(format[from:], key)
		if i < 0 {
			return positions
		}
		pctPos := from + i + len(key)
		if pctPos < len(format) && format[pctPos] == '%' {
			positions = append(positions, pctPos)
		}
		from = from + i + len(key)
	}
}

// Count earlier non-escaped format verbs to locate the corresponding argument.
func operandsBefore(format string, pos int) int {
	count := 0
	for i := 0; i < pos; {
		if format[i] != '%' {
			i++
			continue
		}
		if i+1 < len(format) && format[i+1] == '%' {
			i += 2 // escaped percent — not an operand
			continue
		}
		j := i + 1
		for j < len(format) && strings.IndexByte("+-# 0.123456789*", format[j]) >= 0 {
			j++
		}
		count++
		i = j + 1
	}
	return count
}

// Find go.mod so source scanning is independent of the invocation directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found walking up from test dir")
		}
		dir = parent
	}
}
