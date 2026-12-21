// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestSQLOwnership(t *testing.T) {
	owners := map[string]string{}
	for _, table := range strings.Fields(`
		members members_v2 member_domains api_keys email_aliases address_allocations app_grants
		inbound_routes domain_inbound_modes domain_inbound_mode_events inbox_domain_usage
		pending_enrollments accounts_contacts oauth_auth_requests oauth_sessions oauth_signins
		operator_roles operator_role_audit deletion_audit newsletter_subscribers account_lifetime_counters account_effects
	`) {
		owners[table] = "Accounts"
	}
	for _, table := range strings.Fields(`
		member_mail_holds member_mail_state domain_mail_state api_key_mail_state alias_mail_state inbox_sending_pauses member_support_tiers
		delivery_senders messages feedback_events complaint_deliveries rate_counters domain_rate_counters suppressions provider_delivery_holds
		send_test_results pds_submission_accounting pds_local_delivery_targets relay_events inbound_messages dmarc_reports dmarc_records
		verp_bounce_claims fbl_report_claims application_bounce_reports application_bounce_preferences webhook_endpoints webhook_deliveries
		inbound_webhook_endpoints inbound_webhook_deliveries warmup_seed_addresses operator_warmup_sends
		sentinel_profiles sentinel_window_fingerprints sentinel_recipient_attempts sentinel_alerts
		sentinel_overrides sentinel_window_recipient_domains sentinel_hourly_baselines sentinel_alert_reviews account_cleanup_receipts
		bypass_dids bypass_audit accounts_mail_receipts account_notice_receipts pending_notifications pending_revocations
		pending_unrevocations lifetime_counters credit_budget_snapshot credit_budget_accounts credit_usage
		credit_accepted_batches credit_batch_messages
	`) {
		owners[table] = "Relay"
	}

	shared := map[string]bool{}
	for _, table := range strings.Fields(`
		member_review_notes operator_action_audit consumed_console_tickets
		schema_version data_migrations relay_fk_rebuild
	`) {
		shared[table] = true
	}

	fset := token.NewFileSet()
	var files []*ast.File
	constants := map[string]ast.Expr{}
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
		for _, decl := range file.Decls {
			if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.CONST {
				for _, spec := range g.Specs {
					v := spec.(*ast.ValueSpec)
					for i, value := range v.Values {
						constants[v.Names[i].Name] = value
					}
				}
			}
		}
	}

	// Keep trigger bodies together. Other semicolons end independent statements.
	literals := regexp.MustCompile(`(?s)'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/`)
	triggers := regexp.MustCompile(`(?is)\bCREATE\s+TRIGGER\b.*?;\s*END\b`)
	words := regexp.MustCompile(`[a-z_][a-z_0-9]*`)
	createTable := regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z_0-9]*)`)
	// Runtime-built joins are not checked.

	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				query := literals.ReplaceAllString(sqlSource(lit, constants), " ")
				for _, match := range createTable.FindAllStringSubmatch(query, -1) {
					name := strings.ToLower(match[1])
					if owners[name] == "" && !shared[name] {
						t.Errorf("%s: table %s has no owner", fset.Position(lit.Pos()), name)
					}
				}
			}
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			expr, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			query := literals.ReplaceAllString(sqlSource(expr, constants), " ")
			query = triggers.ReplaceAllStringFunc(query, func(trigger string) string {
				return strings.ReplaceAll(trigger, ";", " ")
			})
			for statement := range strings.SplitSeq(strings.ToLower(query), ";") {
				var table, owner string
				for _, name := range words.FindAllString(statement, -1) {
					side := owners[name]
					if side == "" {
						continue
					}
					if owner != "" && side != owner {
						t.Errorf("%s: SQL mixes %s and %s", fset.Position(n.Pos()), table, name)
						break
					}
					table, owner = name, side
				}
			}
			return true
		})
	}
}

func sqlSource(expr ast.Expr, constants map[string]ast.Expr) string {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, _ := strconv.Unquote(e.Value)
			return s
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return sqlSource(e.X, constants) + sqlSource(e.Y, constants)
		}
	case *ast.Ident:
		return sqlSource(constants[e.Name], constants)
	case *ast.ParenExpr:
		return sqlSource(e.X, constants)
	}
	return " "
}
