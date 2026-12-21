// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What is evaluated: the mail-template loader renders every user-facing
// HTML template with contextual escaping, and an on-disk override
// directory replaces named templates while absent files keep embedded
// defaults.
// Why it matters: moving email HTML out of Go (issue #266) must not
// reintroduce the #263 preheader injection class, and operators need a
// no-rebuild branding path.
// Inputs: data structs whose fields contain HTML metacharacters; a
// temp override dir supplying a custom shell and one body.
// Pass criterion: no raw hostile sequence appears in any rendered
// document; override markers appear and default markers disappear only
// for overridden files; defaults render without an override dir.
// Runtime cost: negligible (in-process template execution).
func mustExecHTML(t *testing.T, set *mailTemplates, name string, data any) string {
	t.Helper()
	out, err := set.execHTML(name, data)
	if err != nil {
		t.Fatalf("execHTML(%s): %v", name, err)
	}
	return out
}

func TestMailTemplates_EscapeHostileFieldsEverywhere(t *testing.T) {
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatalf("loadMailTemplates: %v", err)
	}
	hostile := `bad"<b>example.com`
	escaped := "bad&#34;&lt;b&gt;example.com"

	htmls := map[string]func() string{
		"signup_verification": func() string {
			return mustExecHTML(t, set, "body_signup_verification.html", SignupVerificationData{VerifyURL: "https://relay.example/v?t=" + hostile})
		},
		"email_verification": func() string {
			return mustExecHTML(t, set, "body_email_verification.html", EmailVerificationData{Domain: hostile, VerifyURL: "https://relay.example/v"})
		},
		"member_welcome": func() string {
			return mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: hostile})
		},
		"key_regenerated": func() string {
			return mustExecHTML(t, set, "body_key_regenerated.html", KeyRegeneratedData{Domain: hostile})
		},
		"deletion_scheduled": func() string {
			return mustExecHTML(t, set, "body_deletion_scheduled.html", DeletionScheduledData{Handle: hostile, DeletionDate: "2026-11-01", ReactivateURL: "https://relay.example/r", ExportURL: "https://relay.example/e"})
		},
		"deletion_reminder": func() string {
			return mustExecHTML(t, set, "body_deletion_reminder.html", DeletionReminderData{Handle: hostile, DeletionDate: "2026-11-01", ReactivateURL: "https://relay.example/r", ExportURL: "https://relay.example/e"})
		},
		"deletion_executed": func() string {
			return mustExecHTML(t, set, "body_deletion_executed.html", DeletionExecutedData{Handle: hostile, ExportURL: "https://relay.example/e", RetentionURL: "https://relay.example/p"})
		},
	}
	for name, render := range htmls {
		t.Run(name, func(t *testing.T) {
			doc := render()
			if strings.Contains(doc, `bad"<b>`) {
				t.Errorf("document contains unescaped field data")
			}
			if strings.Contains(doc, `?t=bad"<b>`) || strings.Contains(doc, `?t=bad%22`+`<b>`) {
				t.Errorf("URL field not contextually escaped")
			}
			if name != "signup_verification" && !strings.Contains(doc, escaped) {
				t.Errorf("document missing escaped form %q", escaped)
			}
		})
	}
}

// Default rendering must keep the locked visible copy that the opmail
// suites pin, so the migration cannot silently drift branding strings.
func TestMailTemplates_DefaultsKeepLockedCopy(t *testing.T) {
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatalf("loadMailTemplates: %v", err)
	}
	welcome := mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: "mail.example.com"})
	for _, want := range []string{`>comail</td>`, `https://comail.at/account`, `https://docs.comail.at/docs/send-api`, `https://comail.at/cammie-email.png`, `alt="Cammie"`, `>comail.at</a>`, `color:#012102;font-weight:700;font-family:`} {
		if !strings.Contains(welcome, want) {
			t.Errorf("default welcome missing locked string %q", want)
		}
	}
	sched, err := set.renderText("text_deletion_scheduled.txt", DeletionScheduledData{Handle: "handle.example", DeletionDate: "2026-06-01", ReactivateURL: "https://relay.example/r", ExportURL: "https://relay.example/e"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sched, "Reach out at hi@atmos.email if anything's unclear.") {
		t.Errorf("deletion text lost locked support-email line:\n%s", sched)
	}
}

// An override directory replaces only the files it provides; everything
// else falls back to embedded defaults.
func TestMailTemplates_OverrideDirReplacesNamedFiles(t *testing.T) {
	dir := t.TempDir()
	customBlocks := `{{define "emailHead"}}<html><body data-brand="CUSTOM-BLOCKS">{{end}}{{define "emailFoot"}}</body></html>{{end}}{{define "cta"}}CTA{{end}}`
	if err := os.WriteFile(filepath.Join(dir, "blocks.html"), []byte(customBlocks), 0o644); err != nil {
		t.Fatal(err)
	}
	customBody := `{{template "emailHead" .}}CUSTOM-BODY {{.Data.Domain}}{{template "emailFoot" .}}`
	if err := os.WriteFile(filepath.Join(dir, "body_member_welcome.html"), []byte(customBody), 0o644); err != nil {
		t.Fatal(err)
	}
	set, err := loadMailTemplates(dir)
	if err != nil {
		t.Fatalf("loadMailTemplates(override): %v", err)
	}
	welcome := mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: "mail.example.com"})
	if !strings.Contains(welcome, `data-brand="CUSTOM-BLOCKS"`) {
		t.Errorf("override blocks not used:\n%s", welcome)
	}
	if !strings.Contains(welcome, "CUSTOM-BODY mail.example.com") {
		t.Errorf("override body not used:\n%s", welcome)
	}
	key := mustExecHTML(t, set, "body_key_regenerated.html", KeyRegeneratedData{Domain: "mail.example.com"})
	if !strings.Contains(key, `data-brand="CUSTOM-BLOCKS"`) {
		t.Errorf("override blocks must apply to non-overridden bodies too")
	}
	if !strings.Contains(key, "was just rotated") {
		t.Errorf("non-overridden body lost its default copy:\n%s", key)
	}

	def, err := loadMailTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mustExecHTML(t, def, "body_member_welcome.html", MemberWelcomeData{Domain: "x"}), "CUSTOM-BLOCKS") {
		t.Errorf("default loader must not read the override dir")
	}
}

// A broken override file must fail the load loudly, not silently send
// unbranded or half-rendered mail.
func TestMailTemplates_BrokenOverrideFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "body_member_welcome.html"), []byte(`{{.Nope`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMailTemplates(dir); err == nil {
		t.Fatal("loadMailTemplates accepted a malformed override; want parse error")
	}
}

// The unsubscribe confirmation page renders through the same embedded
// template machinery with the recipient contextually escaped.
func TestMailTemplates_UnsubscribePageEscapesRecipient(t *testing.T) {
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	page, err := set.renderUnsubscribeConfirm(`weird"<b>@example.com`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page, "weird&#34;&lt;b&gt;@example.com") {
		t.Errorf("recipient not escaped on unsubscribe page:\n%s", page)
	}
	if strings.Contains(page, `<b>@example.com`) {
		t.Errorf("raw recipient markup reached the unsubscribe page")
	}
}

// What is evaluated: brand URL overrides must be https and palette
// values must be plain CSS colors — the checks run at brand-build
// time so hostile scheme/CSS payloads never reach a rendered
// attribute in the first place.
// Why it matters: brand fields interpolate into href and style
// contexts; javascript:/data: links or url(...)/expression payloads
// in colors would otherwise survive generic HTML escaping.
// Inputs: overrides with hostile URL schemes and CSS payloads.
// Pass criterion: WithOverrides rejects them; the default brand and a
// benign override both pass and render. Runtime cost: negligible.
func TestMailTemplates_BrandOverridesRejectUnsafeURLsAndCSS(t *testing.T) {
	badURLs := []string{
		"javascript:alert(1)",
		"data:text/html,<b>",
		"http://plain.example",
		"ftp://files.example",
		"//protocol-relative.example/logo.png",
		"",
	}
	for _, u := range badURLs {
		for _, field := range []struct {
			name string
			set  func(o *MailBrandOverrides, v string)
		}{
			{"LogoURL", func(o *MailBrandOverrides, v string) { o.LogoURL = v }},
			{"HomeURL", func(o *MailBrandOverrides, v string) { o.HomeURL = v }},
			{"DocsURL", func(o *MailBrandOverrides, v string) { o.DocsURL = v }},
			{"AccountURL", func(o *MailBrandOverrides, v string) { o.AccountURL = v }},
		} {
			o := MailBrandOverrides{}
			if u == "" {
				// empty keeps the default; must NOT error
				if _, err := DefaultMailBrand().WithOverrides(o); err != nil {
					t.Errorf("empty %s override errored: %v", field.name, err)
				}
				continue
			}
			field.set(&o, u)
			if _, err := DefaultMailBrand().WithOverrides(o); err == nil {
				t.Errorf("%s=%q accepted; want https-only rejection", field.name, u)
			}
		}
	}

	badColors := []string{
		`url(javascript:alert(1))`,
		`expression(alert(1))`,
		`#fff; background:url(https://evil.example/x)`,
		`red}' style='x`,
		`" onmouseover="alert(1)`,
		`rgb(1,2,3) url(x)`,
	}
	for _, c := range badColors {
		o := MailBrandOverrides{Palette: map[string]string{"card": c}}
		if _, err := DefaultMailBrand().WithOverrides(o); err == nil {
			t.Errorf("palette %q accepted; want CSS-literal rejection", c)
		}
	}
	for _, c := range []string{"#aabbcc", "#abc", "white", ""} {
		o := MailBrandOverrides{Palette: map[string]string{"card": c}}
		if _, err := DefaultMailBrand().WithOverrides(o); err != nil {
			t.Errorf("palette %q rejected; want accepted", c)
		}
	}

	// A benign full override renders with the operator's values in
	// href and style contexts.
	good, err := DefaultMailBrand().WithOverrides(MailBrandOverrides{
		Name:       "acme mail",
		HomeURL:    "https://mail.acme.example",
		DocsURL:    "https://docs.acme.example/docs",
		AccountURL: "https://mail.acme.example/account",
		LogoURL:    "https://mail.acme.example/logo.png",
		Palette:    map[string]string{"card": "#101820"},
	})
	if err != nil {
		t.Fatalf("benign override rejected: %v", err)
	}
	set := &mailTemplates{html: defaultMailTemplates.html, texts: defaultMailTemplates.texts, brand: good}
	doc := mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: "acme.example"})
	for _, want := range []string{
		`href="https://mail.acme.example"`,
		`background:#101820`,
		`>acme mail</td>`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("benign override render missing %q", want)
		}
	}
}

// Each message must retain its own preview copy when all templates are loaded.
func TestMailTemplates_PreheadersStayWithTheirBodies(t *testing.T) {
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	docs := []struct{ doc, want string }{
		{mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: "welcome.example"}), "Your domain welcome.example is approved and ready to send."},
		{mustExecHTML(t, set, "body_key_regenerated.html", KeyRegeneratedData{Domain: "key.example"}), "The API key for key.example was regenerated."},
		{mustExecHTML(t, set, "body_signup_verification.html", SignupVerificationData{VerifyURL: "https://example.test/v"}), "Confirm your email to finish setting up your comail account."},
	}
	for _, d := range docs {
		if !strings.Contains(d.doc, d.want) {
			t.Errorf("missing preheader %q", d.want)
		}
		if strings.Contains(d.doc, "ZgotmplZ") {
			t.Error("default style or URL was rejected by contextual escaping")
		}
	}
}

// Bad operator templates must stop a send before it reaches either transport.
func TestMailTemplates_RenderErrorPreventsSend(t *testing.T) {
	for _, file := range []string{"body_member_welcome.html", "text_member_welcome.txt"} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, file), []byte(`{{.Data.Nonexistent}}`), 0600); err != nil {
				t.Fatal(err)
			}
			set, err := loadMailTemplates(dir)
			if err != nil {
				t.Fatal(err)
			}
			m, cap := newTestOpMailer()
			m.SetMailTemplates(set)
			if _, err = m.SendMemberWelcome(OpMailContext{RelayDomain: "example.test"}, "member@example.test", MemberWelcomeData{Domain: "example.test"}); err == nil {
				t.Fatal("render error was silently sent")
			}
			if len(cap.lastData) != 0 {
				t.Fatal("render failure reached transport")
			}
		})
	}
}

// The same configured templates must reach the HTTP confirmation consumer.
func TestMailTemplates_UnsubscribeOverrideReachesHandler(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "unsubscribe_confirm.html"), []byte(`{{.Brand.Name}}: {{.Recipient}}`), 0600); err != nil {
		t.Fatal(err)
	}
	set, err := loadMailTemplates(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("synthetic-template-test-key-32bytes")
	u := NewUnsubscriber(key, newFakeSuppStore(), "https://example.test")
	u.SetMailTemplates(set)
	token := SignUnsubToken(key, UnsubToken{MemberDID: "did:plc:fixture", Recipient: "user@example.test", ExpiresAt: time.Now().Add(time.Hour)})
	w := httptest.NewRecorder()
	u.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/u/"+token, nil))
	if w.Code != 200 || w.Body.String() != "comail: user@example.test" {
		t.Fatalf("confirmation: %d %q", w.Code, w.Body.String())
	}
}

func TestMailTemplates_UnsubscribeLayoutWithOtherOverrides(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "text_member_welcome.txt"), []byte("custom welcome"), 0600); err != nil {
		t.Fatal(err)
	}
	set, err := loadMailTemplates(dir)
	if err != nil {
		t.Fatal(err)
	}
	page, err := set.renderUnsubscribeConfirm("reader@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page, `aria-label="comail home"`) || !strings.Contains(page, "<main") {
		t.Fatal("an unrelated mail override replaced the shared confirmation layout")
	}
}

func TestMailTemplates_UnsubscribeKeepsCustomBrand(t *testing.T) {
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	set.brand.Name = "Example Mail"
	page, err := set.renderUnsubscribeConfirm("reader@example.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page, "Example Mail relay") {
		t.Fatal("confirmation lost the configured operator brand")
	}
}

// Action links supplied as message data must retain URL-context escaping.
// These in-process renders reject executable schemes without sending mail.
func TestMailTemplates_ActionURLsUseContextualEscaping(t *testing.T) {
	unsafe := "javascript:alert(1)"
	set, err := loadMailTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	docs := []string{
		mustExecHTML(t, set, "body_signup_verification.html", SignupVerificationData{VerifyURL: unsafe}),
		mustExecHTML(t, set, "body_email_verification.html", EmailVerificationData{Domain: "example.test", VerifyURL: unsafe}),
		mustExecHTML(t, set, "body_deletion_scheduled.html", DeletionScheduledData{Handle: "fixture", ReactivateURL: unsafe, ExportURL: unsafe}),
		mustExecHTML(t, set, "body_deletion_reminder.html", DeletionReminderData{Handle: "fixture", ReactivateURL: unsafe, ExportURL: unsafe}),
		mustExecHTML(t, set, "body_deletion_executed.html", DeletionExecutedData{Handle: "fixture", ExportURL: unsafe, RetentionURL: unsafe}),
	}
	for i, doc := range docs {
		if strings.Contains(doc, unsafe) || !strings.Contains(doc, `href="#ZgotmplZ"`) {
			t.Errorf("template %d did not reject action URL", i)
		}
	}
}

// Child documentation links preserve URL query and fragment semantics while
// joining the path. These rendered-message fixtures run entirely in process.
func TestMailTemplates_DocsChildURL(t *testing.T) {
	cases := []struct{ name, base, want string }{
		{"trailing slash", "https://docs.example.test/docs/", "https://docs.example.test/docs/send-api"},
		{"query", "https://docs.example.test/docs?lang=en&view=full", "https://docs.example.test/docs/send-api?lang=en&amp;view=full"},
		{"fragment", "https://docs.example.test/docs#examples", "https://docs.example.test/docs/send-api#examples"},
		{"combined", "https://docs.example.test/docs/?lang=en#examples", "https://docs.example.test/docs/send-api?lang=en#examples"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			brand, err := DefaultMailBrand().WithOverrides(MailBrandOverrides{DocsURL: tc.base})
			if err != nil {
				t.Fatal(err)
			}
			set, err := defaultMailTemplates.WithBrand(brand)
			if err != nil {
				t.Fatal(err)
			}
			doc := mustExecHTML(t, set, "body_member_welcome.html", MemberWelcomeData{Domain: "example.test"})
			if !strings.Contains(doc, `href="`+tc.want+`"`) {
				t.Errorf("missing child link %q", tc.want)
			}
			if !strings.Contains(doc, `href="`+strings.ReplaceAll(tc.base, "&", "&amp;")+`"`) {
				t.Error("footer base documentation link changed")
			}
		})
	}
}
