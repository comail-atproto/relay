// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// The AST check requires exported Store methods returning struct slices to
// have a parameter named with "limit", a type named with "Filter", or an entry
// in listPaginationExclusions with a reason. Scalar slices are exempt.
// These parameter conventions identify pagination; the check examines method
// signatures without verifying their SQL. Keep pagination beside its store API.

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// listPaginationExclusions explains why each method may return an unbounded
// struct slice: owner scope, configuration size, a background consumer, an
// export or lookup with a separate paged UI method, or a pending follow-up.
var listPaginationExclusions = map[string]string{
	// --- per-DID / per-owner scope (bounded by a single owner) ---
	"GetMemberWithDomains":              "per-DID scope: one member's domains",
	"ListMemberDomains":                 "per-DID scope: one member's domains",
	"ListAPIKeys":                       "per-member/domain scope: a member's keys",
	"ListActiveAPIKeys":                 "per-member/domain scope: a member's active keys",
	"ListActivePendingEnrollmentsByDID": "per-DID scope: one member's pending enrollments",
	"ListAliasesByMember":               "per-DID scope: one member's aliases",
	"ListAppGrantsByMember":             "per-DID scope: one member's OAuth app grants",
	"ListWebhookEndpoints":              "per-member scope: a member's webhook endpoints",
	"ListWebhookEndpointsForOutbox":     "per-member scope: narrow metadata projection of one member's webhook endpoints",
	"ListWebhookEndpointsTx":            "transactional wrapper: same per-member endpoint scope as ListWebhookEndpoints",
	"ListInboundWebhookEndpoints":       "per-member scope: a member's inbound webhook endpoints (chainlink #1528)",
	"ListInboundRoutesByMember":         "per-DID scope: a member's inbound routes (chainlink #1547)",
	"ListMembersWithDomainsByDIDs":      "bounded input: IN(<=N) over a caller-supplied DID set",
	"PreparePDSAccounting":              "bounded input: rejects batches outside 1–100 recipients and returns one result per recipient",

	// --- *Page sibling serves the UI; this all-rows variant is non-UI ---
	"ListMembersWithDomains":          "non-UI: JSON API + background evaluator; /ui/members uses ListMembersWithDomainsFilteredPage (#1316)",
	"ListMembersWithDomainsFiltered":  "pending-review queue + operator-pending; status='pending' subset is operationally small; #1316 PR8a",
	"ListMembers":                     "non-UI: background/admin-API; member UI uses ListMembersWithDomainsFilteredPage (#1316)",
	"ListSuspendedMembersWithDomains": "review queue uses ListSuspendedMembersWithDomainsPage (#1316 PR8c); kept as a building block",
	"ListSuppressions":                "member-detail uses ListSuppressionsPage (#1316 PR5); kept for the deletion export (all rows)",
	"ListMemberReviewNotes":           "member-detail uses ListMemberReviewNotesPage (#1316 PR5); kept for review-queue's last-review lookup",
	"ListDeadLetterNotifications":     "dashboard uses ListDeadLetterNotificationsPage (#1316 PR7); kept for the opmail export",

	// --- config cardinality (fixed/operator-sized, not user-growth) ---
	"ListSentinelProfiles":             "config cardinality: sentinel detector profiles",
	"GetActiveSentinelOverrides":       "config cardinality: active sentinel overrides (small)",
	"ListSentinelHourlyBaselines":      "bounded: per-profile hourly baselines (fixed 24 buckets/profile)",
	"ListFoundingMembers":              "bounded cohort: the founding-member set is closed",
	"ListWarmupSeeds":                  "config cardinality: operator-managed warmup seed addresses (small, fixed)",
	"CountOperatorWarmupSendsByDomain": "config cardinality: one row per recipient domain of the operator-managed seed addresses (small, fixed — mirrors ListWarmupSeeds)",
	"CountWarmupSendsBySeed":           "config cardinality: one row per seed address of the operator-managed set (small, fixed — mirrors ListWarmupSeeds)",
	"CountWarmupSendsByKind":           "config cardinality: one row per sending identity kind (2 fixed values: shared_platform / our_domain)",
	"ListWarmupOurDomains":             "config cardinality: one row per enrolled member domain that has warmed (bounded by enrollment, not send growth — mirrors ListWarmupSeeds)",
	"DomainHealthNotifications":        "bounded: one status per fixed webhook event type (4 events) for a single domain",

	// --- background batch / worker (not a rendered UI list) ---
	"DueRevocations":   "background worker: drains the revocation queue in batches",
	"DueUnrevocations": "background worker: drains the unrevocation queue in batches (#1005)",
	"DMARCDailyCounts": "bounded: fixed daily buckets over a date window (chart series)",
}

func TestListMethodsAreBoundedOrAllowlisted(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read relaystore dir: %v", err)
	}
	fset := token.NewFileSet()

	var violations []string
	seen := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fn, isFn := n.(*ast.FuncDecl)
			if !isFn || fn.Recv == nil || fn.Name == nil || !fn.Name.IsExported() {
				return true
			}
			if !isStoreReceiver(fn.Recv) || fn.Type.Results == nil {
				return true
			}
			elem, isStructSlice := sliceOfStructResult(fn.Type.Results)
			if !isStructSlice {
				return true
			}
			method := fn.Name.Name
			seen[method] = true
			if methodIsBounded(fset, fn.Type.Params) {
				return true
			}
			if _, allowed := listPaginationExclusions[method]; allowed {
				return true
			}
			pos := fset.Position(fn.Pos())
			violations = append(violations,
				method+" (returns []"+elem+") at "+name+":"+strconv.Itoa(pos.Line))
			return true
		})
	}

	if len(violations) > 0 {
		t.Fatalf("unbounded slice-returning *Store method(s) — pagination guardrail (#1318):\n  %s\n\n"+
			"Each must EITHER take a `limit int` param or a *…Filter struct (the bounded convention,\n"+
			"see ListRelayEvents / ListMembersWithDomainsFilteredPage), OR be added to\n"+
			"listPaginationExclusions in this file with a one-line justification.\n"+
			"Add pagination with the corresponding store API contract.",
			strings.Join(violations, "\n  "))
	}

	// Keep the allowlist honest: an entry for a method that no longer exists (or
	// became bounded) is stale and must be removed.
	var stale []string
	for method := range listPaginationExclusions {
		if !seen[method] {
			stale = append(stale, method)
		}
	}
	if len(stale) > 0 {
		t.Fatalf("stale listPaginationExclusions entries (method gone or now bounded — remove them): %s",
			strings.Join(stale, ", "))
	}
}

// isStoreReceiver reports whether the receiver is *Store.
func isStoreReceiver(recv *ast.FieldList) bool {
	if recv == nil || len(recv.List) != 1 {
		return false
	}
	star, ok := recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "Store"
}

// sliceOfStructResult returns the element type name and true if any result is a
// slice ([]T or []*T) whose element is a struct type (not a predeclared scalar).
func sliceOfStructResult(results *ast.FieldList) (string, bool) {
	for _, fld := range results.List {
		arr, ok := fld.Type.(*ast.ArrayType)
		if !ok || arr.Len != nil { // slice only, not [N]T
			continue
		}
		elt := arr.Elt
		if star, ok := elt.(*ast.StarExpr); ok {
			elt = star.X
		}
		switch t := elt.(type) {
		case *ast.Ident:
			if scalarTypes[t.Name] {
				continue
			}
			return t.Name, true
		case *ast.SelectorExpr: // pkg.Type — treat as a struct value
			return t.Sel.Name, true
		}
	}
	return "", false
}

var scalarTypes = map[string]bool{
	"string": true, "byte": true, "rune": true, "bool": true, "error": true,
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
	"float32": true, "float64": true, "any": true,
}

// methodIsBounded reports whether the param list carries a paging bound: a param
// named with "limit" (case-insensitive), or a param whose type mentions "Filter"
// (the capped *…Filter convention).
func methodIsBounded(fset *token.FileSet, params *ast.FieldList) bool {
	if params == nil {
		return false
	}
	for _, fld := range params.List {
		for _, nm := range fld.Names {
			if strings.Contains(strings.ToLower(nm.Name), "limit") {
				return true
			}
		}
		var b strings.Builder
		if err := printer.Fprint(&b, fset, fld.Type); err == nil {
			if strings.Contains(b.String(), "Filter") {
				return true
			}
		}
	}
	return false
}
