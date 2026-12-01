// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// System mail uses embedded templates, with optional per-file operator overrides.
// HTML templates retain contextual escaping for fields, links and styles.

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	texttemplate "text/template"
)

//go:embed mailtemplates/*.html mailtemplates/*.txt
var mailTemplatesFS embed.FS

// MailBrand carries every operator-configurable value rendered into
// system mail. Palette values must be plain CSS color literals
// (#rgb/#rrggbb or a known name) because they interpolate into style
// attributes; URLs must be https to be accepted as brand links.
type MailBrand struct {
	Name         string
	RelayDomain  string
	SupportEmail string
	LogoURL      string
	HomeURL      string
	DocsURL      string
	AccountURL   string
	PageColor    string
	CardColor    string
	HeaderColor  string
	TextColor    string
	AccentColor  string
	WarningColor string
	MutedColor   string
	DividerColor string
	ChipColor    string
}

// DefaultMailBrand returns the Comail identity. The palette mirrors
// the web app (web/styles/public.css); keep the two in sync when the
// brand changes.
func DefaultMailBrand() MailBrand {
	return MailBrand{
		Name:         "comail",
		RelayDomain:  "atmos.email",
		SupportEmail: "hi@atmos.email",
		LogoURL:      "https://comail.at/cammie-email.png",
		HomeURL:      "https://comail.at",
		DocsURL:      "https://docs.comail.at/docs",
		AccountURL:   "https://comail.at/account",
		PageColor:    "#fafaf2",
		CardColor:    "#dfe0c0",
		HeaderColor:  "#02413c",
		TextColor:    "#012102",
		AccentColor:  "#3fa1c0",
		WarningColor: "#e1c240",
		MutedColor:   "#5b6660",
		DividerColor: "#b9bd9a",
		ChipColor:    "#ffffff",
	}
}

// MailBrandOverrides is the operator-supplied subset of MailBrand.
// Empty fields keep the default. Palette keys: page, card, header,
// text, accent, warning, muted, divider, chip.
type MailBrandOverrides struct {
	Name         string
	RelayDomain  string
	SupportEmail string
	LogoURL      string
	HomeURL      string
	DocsURL      string
	AccountURL   string
	Palette      map[string]string
}

var mailBrandURLFields = []string{"LogoURL", "HomeURL", "DocsURL", "AccountURL"}

// WithOverrides applies non-empty override values onto b and returns
// the result, then validates. Unknown palette keys are ignored. An
// https requirement violation or an invalid color returns an error so
// misconfiguration fails at wiring time, not mid-send.
func (b MailBrand) WithOverrides(o MailBrandOverrides) (MailBrand, error) {
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&b.Name, o.Name)
	set(&b.RelayDomain, o.RelayDomain)
	set(&b.SupportEmail, o.SupportEmail)
	set(&b.LogoURL, o.LogoURL)
	set(&b.HomeURL, o.HomeURL)
	set(&b.DocsURL, o.DocsURL)
	set(&b.AccountURL, o.AccountURL)
	colors := map[string]*string{
		"page": &b.PageColor, "card": &b.CardColor, "header": &b.HeaderColor,
		"text": &b.TextColor, "accent": &b.AccentColor, "warning": &b.WarningColor,
		"muted": &b.MutedColor, "divider": &b.DividerColor, "chip": &b.ChipColor,
	}
	for k, v := range o.Palette {
		if dst, ok := colors[k]; ok && v != "" {
			*dst = v
		}
	}
	if err := b.validate(); err != nil {
		return MailBrand{}, err
	}
	return b, nil
}

// cssColorRE accepts plain CSS color literals: #rgb/#rrggbb and a
// conservative set of names. Anything else (url(), expression-like
// constructs, quotes, braces) is rejected so a style attribute can
// only ever carry a color.
var cssColorRE = regexp.MustCompile(`^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$|^(black|white|red|blue|green|gray|grey|silver|maroon|navy|olive|purple|teal|yellow|orange)$`)

func (b MailBrand) validate() error {
	for _, f := range mailBrandURLFields {
		v := ""
		switch f {
		case "LogoURL":
			v = b.LogoURL
		case "HomeURL":
			v = b.HomeURL
		case "DocsURL":
			v = b.DocsURL
		case "AccountURL":
			v = b.AccountURL
		}
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("mail brand %s must be an absolute https URL", f)
		}
	}
	for name, v := range map[string]string{
		"page": b.PageColor, "card": b.CardColor, "header": b.HeaderColor,
		"text": b.TextColor, "accent": b.AccentColor, "warning": b.WarningColor,
		"muted": b.MutedColor, "divider": b.DividerColor, "chip": b.ChipColor,
	} {
		if !cssColorRE.MatchString(v) {
			return fmt.Errorf("mail brand %s color must be a CSS #hex or named color, got %q", name, v)
		}
	}
	if b.Name == "" {
		return fmt.Errorf("mail brand Name is required")
	}
	return nil
}

// mailTemplateNames enumerates every template file the loader must
// resolve. body_*.html are full documents composed from the shared
// blocks; text_*.txt render standalone. Keep in sync with the
// embedded directory.
var mailTemplateNames = []string{
	"blocks.html",
	"body_signup_verification.html",
	"body_email_verification.html",
	"body_member_welcome.html",
	"body_key_regenerated.html",
	"body_deletion_scheduled.html",
	"body_deletion_reminder.html",
	"body_deletion_executed.html",
	"unsubscribe_confirm.html",
	"text_operator_ping.txt",
	"text_fbl_complaint.txt",
	"text_member_welcome.txt",
	"text_key_regenerated.txt",
	"text_email_verification.txt",
	"text_signup_verification.txt",
	"text_deletion_scheduled.txt",
	"text_deletion_reminder.txt",
	"text_deletion_executed.txt",
}

// mailTemplates holds the parsed, ready-to-execute template set. The
// zero value is unusable; construct via loadMailTemplates.
type mailTemplates struct {
	html  map[string]*template.Template // separate body definitions, shared layout
	texts map[string]*texttemplate.Template
	brand MailBrand
}

// mailTemplateData is the execution context for body and text
// templates: the per-kind Data struct plus Brand. The dict template
// function builds argument maps for {{template "cta" ...}}; it moves
// plain values only and produces no markup.
type mailTemplateData struct {
	Data  any
	Brand MailBrand
}

func mailTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"dict": func(kv ...any) map[string]any {
			m := make(map[string]any, len(kv)/2)
			for i := 0; i+1 < len(kv); i += 2 {
				if k, ok := kv[i].(string); ok {
					m[k] = kv[i+1]
				}
			}
			return m
		},
	}
}

// loadMailTemplates parses every template name from the embedded
// filesystem, replacing any file present in overrideDir (empty
// disables overrides). Shared layout is cloned into an html/template
// set per body so its preheader cannot replace another message's.
// Malformed files fail loading; execution errors prevent sending.
func loadMailTemplates(overrideDir string) (*mailTemplates, error) {
	read := func(name string) (string, error) {
		if overrideDir != "" {
			if b, err := os.ReadFile(filepath.Join(overrideDir, name)); err == nil {
				return string(b), nil
			} else if !os.IsNotExist(err) {
				return "", fmt.Errorf("mail template override %s: %w", name, err)
			}
		}
		b, err := mailTemplatesFS.ReadFile("mailtemplates/" + name)
		if err != nil {
			return "", fmt.Errorf("embedded mail template %s: %w", name, err)
		}
		return string(b), nil
	}

	if overrideDir != "" {
		info, err := os.Stat(overrideDir)
		if err != nil {
			return nil, fmt.Errorf("mail template directory: %w", err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("mail template path is not a directory")
		}
	}
	blocks, err := read("blocks.html")
	if err != nil {
		return nil, err
	}
	layout, err := template.New("mail").Funcs(mailTemplateFuncs()).Parse(blocks)
	if err != nil {
		return nil, fmt.Errorf("parse blocks.html: %w", err)
	}
	set := &mailTemplates{html: make(map[string]*template.Template), texts: make(map[string]*texttemplate.Template), brand: DefaultMailBrand()}
	for _, name := range mailTemplateNames {
		if name == "blocks.html" {
			continue
		}
		src, err := read(name)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(name, ".html") {
			body, err := layout.Clone()
			if err != nil {
				return nil, err
			}
			body, err = body.New(name).Parse(src)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", name, err)
			}
			set.html[name] = body
		} else {
			body, err := texttemplate.New(name).Parse(src)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", name, err)
			}
			set.texts[name] = body
		}
	}
	return set, nil
}

// execHTML executes one body template into a full document string.
func (s *mailTemplates) execHTML(name string, data any) (string, error) {
	t := s.html[name]
	if t == nil {
		return "", fmt.Errorf("mail template %s not loaded", name)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, mailTemplateData{Data: data, Brand: s.brand}); err != nil {
		return "", fmt.Errorf("execute %s: %w", name, err)
	}
	return buf.String(), nil
}

// renderText executes a text_*.txt template. text/template escapes
// nothing; these bodies are plain prose whose interpolated values are
// URLs, DIDs, domains, and dates supplied by the relay itself.
func (s *mailTemplates) renderText(name string, data any) (string, error) {
	t, ok := s.texts[name]
	if !ok {
		return "", fmt.Errorf("mail template %s not loaded", name)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, mailTemplateData{Data: data, Brand: s.brand}); err != nil {
		return "", fmt.Errorf("execute %s: %w", name, err)
	}
	return buf.String(), nil
}

// Existing render helpers use the embedded defaults. Operator sends use
// their configured set and propagate rendering errors before dispatch.
var defaultMailTemplates = func() *mailTemplates {
	set, err := loadMailTemplates("")
	if err != nil {
		panic(fmt.Sprintf("relay: embedded mail templates invalid: %v", err))
	}
	return set
}()

func (s *mailTemplates) renderSignupVerificationHTML(d SignupVerificationData) string {
	out, err := s.execHTML("body_signup_verification.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderEmailVerificationHTML(d EmailVerificationData) string {
	out, err := s.execHTML("body_email_verification.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderMemberWelcomeHTML(d MemberWelcomeData) string {
	out, err := s.execHTML("body_member_welcome.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderKeyRegeneratedHTML(d KeyRegeneratedData) string {
	out, err := s.execHTML("body_key_regenerated.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderDeletionScheduledHTML(d DeletionScheduledData) string {
	out, err := s.execHTML("body_deletion_scheduled.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderDeletionReminderHTML(d DeletionReminderData) string {
	out, err := s.execHTML("body_deletion_reminder.html", d)
	if err != nil {
		return ""
	}
	return out
}

func (s *mailTemplates) renderDeletionExecutedHTML(d DeletionExecutedData) string {
	out, err := s.execHTML("body_deletion_executed.html", d)
	if err != nil {
		return ""
	}
	return out
}

// SetMailTemplates installs an operator-configured template set
// (brand + overrides) on an OpMailer. Pass nil to keep the embedded
// defaults. Call at startup; the mailer shares the set concurrently,
// which is safe because html/template execution is read-only after
// parse.
func (m *OpMailer) SetMailTemplates(set *mailTemplates) {
	if set != nil {
		m.templates = set
	}
}

// renderUnsubscribeConfirm renders the unsubscribe confirmation page
// with the recipient contextually escaped.
func (s *mailTemplates) renderUnsubscribeConfirm(recipient string) (string, error) {
	var buf bytes.Buffer
	err := s.html["unsubscribe_confirm.html"].Execute(&buf, struct {
		Brand     MailBrand
		Recipient string
	}{s.brand, recipient})
	if err != nil {
		return "", err
	}
	return buf.String(), nil
}

// HomeLabel keeps the default link caption while following a custom host.
func (b MailBrand) HomeLabel() string { u, _ := url.Parse(b.HomeURL); return u.Host }

// SendAPIURL appends the documentation page without moving query or fragment data.
func (b MailBrand) SendAPIURL() string {
	u, _ := url.Parse(b.DocsURL)
	return u.JoinPath("send-api").String()
}

// LogoAlt preserves the existing default artwork's accessible label.
func (b MailBrand) LogoAlt() string {
	if b.Name == "comail" && b.LogoURL == DefaultMailBrand().LogoURL {
		return "Cammie"
	}
	return b.Name
}

// MailTemplateSet is an immutable parsed set. Install it before sending mail.
type MailTemplateSet = mailTemplates

// LoadMailTemplates loads embedded defaults and optional trusted operator files.
func LoadMailTemplates(dir string) (*MailTemplateSet, error) { return loadMailTemplates(dir) }

// Brand returns a copy of the set's current branding.
func (s *mailTemplates) Brand() MailBrand { return s.brand }

// WithBrand returns a copy with validated branding, leaving this set unchanged.
func (s *mailTemplates) WithBrand(brand MailBrand) (*MailTemplateSet, error) {
	if err := brand.validate(); err != nil {
		return nil, err
	}
	copy := *s
	copy.brand = brand
	return &copy, nil
}
