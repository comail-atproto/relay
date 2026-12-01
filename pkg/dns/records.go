// SPDX-License-Identifier: AGPL-3.0-or-later

package dns

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// parseTags accepts tag-list whitespace and an optional final semicolon, but
// never silently chooses between duplicate tags (RFC 6376 section 3.2).
func parseTags(record string) (map[string]string, error) {
	tags := make(map[string]string)
	parts := strings.Split(record, ";")
	for i, part := range parts {
		part = strings.Trim(part, " \t\r\n")
		if part == "" && i == len(parts)-1 {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if !ok || !tagName.MatchString(name) {
			return nil, errors.New("malformed tag list")
		}
		if _, exists := tags[name]; exists {
			return nil, errors.New("duplicate tag")
		}
		tags[name] = value
	}
	return tags, nil
}

var tagName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// ParseDKIMRecord validates a usable SHA-256 email verification key. TXT chunks
// must already be joined within each RR, as net.Resolver.LookupTXT does.
func ParseDKIMRecord(record string) (crypto.PublicKey, error) {
	tags, err := parseTags(record)
	if err != nil {
		return nil, err
	}
	if v, ok := tags["v"]; ok && (v != "DKIM1" || strings.TrimSpace(strings.SplitN(record, "=", 2)[0]) != "v") {
		return nil, errors.New("invalid DKIM version")
	}
	if h, ok := tags["h"]; ok && !tagListContains(h, "sha256") {
		return nil, errors.New("DKIM key disallows SHA-256")
	}
	if s, ok := tags["s"]; ok && !tagListContains(s, "email") && !tagListContains(s, "*") {
		return nil, errors.New("DKIM key disallows email")
	}
	p, ok := tags["p"]
	if !ok || p == "" {
		return nil, errors.New("missing or revoked DKIM public key")
	}
	p = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(p)
	b, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		return nil, errors.New("invalid DKIM public key encoding")
	}
	switch tags["k"] {
	case "ed25519":
		if len(b) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key length")
		}
		return ed25519.PublicKey(b), nil
	case "", "rsa":
		var key *rsa.PublicKey
		if pub, err := x509.ParsePKIXPublicKey(b); err == nil {
			key, _ = pub.(*rsa.PublicKey)
		} else {
			key, _ = x509.ParsePKCS1PublicKey(b)
		}
		if key == nil || key.N.BitLen() < 1024 || key.E < 3 || key.E%2 == 0 {
			return nil, errors.New("invalid or undersized RSA public key")
		}
		return key, nil
	default:
		return nil, errors.New("unsupported DKIM key algorithm")
	}
}

func tagListContains(list, want string) bool {
	for _, v := range strings.Split(list, ":") {
		if strings.TrimSpace(v) == want {
			return true
		}
	}
	return false
}

// DKIMRecordsMatch compares key material, not provider-specific tag formatting.
// Multiple TXT RRs are ambiguous and must not be concatenated into a key.
func DKIMRecordsMatch(records []string, expected string) bool {
	if len(records) != 1 {
		return false
	}
	key, err := ParseDKIMRecord(records[0])
	if err != nil {
		return false
	}
	want, err := ParseDKIMRecord(expected)
	if err != nil {
		return false
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.Equal(want)
	case ed25519.PublicKey:
		return k.Equal(want)
	}
	return false
}

// IsSPFRecord applies the version boundary from RFC 7208 section 4.5.
func IsSPFRecord(record string) bool {
	return len(record) >= 6 && strings.EqualFold(record[:6], "v=spf1") && (len(record) == 6 || record[6] == ' ')
}

// ParseSPFRecord validates local syntax and rejects an unconditional pass.
// It does not evaluate mechanisms, expand macros, or resolve include/redirect
// targets; those require an SMTP identity and a separately bounded evaluator.
// Returned terms retain their spelling and order for lossless publication.
func ParseSPFRecord(record string) ([]string, error) {
	if !IsSPFRecord(record) {
		return nil, errors.New("missing v=spf1 version")
	}
	for _, c := range record {
		if c < 32 || c > 126 {
			return nil, errors.New("SPF requires printable ASCII and space separators")
		}
	}
	terms := strings.Fields(record)
	seen := make(map[string]bool)
	lookups := 0
	for _, term := range terms[1:] {
		if name, value, ok := strings.Cut(term, "="); ok && spfModifierName.MatchString(name) {
			name = strings.ToLower(name)
			if name == "redirect" || name == "exp" {
				if seen[name] || !spfDomainSpec(value) {
					return nil, errors.New("invalid or duplicate SPF modifier")
				}
				seen[name] = true
				if name == "redirect" {
					lookups++
				}
			} else if !spfMacroString(value) {
				return nil, errors.New("invalid SPF modifier")
			}
			continue
		}
		qualifier := byte('+')
		if strings.ContainsAny(term[:1], "+-~?") {
			qualifier = term[0]
			term = term[1:]
		}
		name := term
		if i := strings.IndexAny(term, ":/"); i >= 0 {
			name = term[:i]
		}
		arg := term[len(name):]
		switch strings.ToLower(name) {
		case "all":
			if arg != "" {
				return nil, errors.New("invalid all mechanism")
			}
			if qualifier == '+' {
				return nil, errors.New("all allows any sender")
			}
		case "ip4", "ip6":
			if !strings.HasPrefix(arg, ":") {
				return nil, errors.New("missing SPF IP address")
			}
			ipText := arg[1:]
			var ip netip.Addr
			if strings.Contains(ipText, "/") {
				p, e := netip.ParsePrefix(ipText)
				if e != nil {
					return nil, errors.New("invalid SPF IP prefix")
				}
				ip = p.Addr()
			} else {
				var e error
				ip, e = netip.ParseAddr(ipText)
				if e != nil {
					return nil, errors.New("invalid SPF IP address")
				}
			}
			if ip.Zone() != "" || ip.Is4() != strings.EqualFold(name, "ip4") {
				return nil, errors.New("SPF address family mismatch")
			}
		case "include", "exists":
			if !strings.HasPrefix(arg, ":") || !spfDomainSpec(arg[1:]) {
				return nil, errors.New("invalid SPF domain mechanism")
			}
			lookups++
		case "ptr":
			if arg != "" && (!strings.HasPrefix(arg, ":") || !spfDomainSpec(arg[1:])) {
				return nil, errors.New("invalid SPF ptr mechanism")
			}
			lookups++
		case "a", "mx":
			if !spfAddressArg(arg) {
				return nil, errors.New("invalid SPF a/mx mechanism")
			}
			lookups++
		default:
			return nil, errors.New("unknown SPF mechanism")
		}
	}
	if lookups > 10 {
		return nil, errors.New("SPF exceeds ten DNS lookup terms")
	}
	return terms, nil
}

// SPF macros are checked as syntax only; expansion belongs to evaluation.
var spfModifierName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

var spfMacro = regexp.MustCompile(`^%\{[slodipvhSLODIPVH][0-9]*[rR]?[.\-+,/_=]*\}`)

func spfMacroString(value string) bool {
	for len(value) > 0 {
		if value[0] == '%' {
			if len(value) > 1 && strings.ContainsRune("%_-", rune(value[1])) {
				value = value[2:]
				continue
			}
			macro := spfMacro.FindString(value)
			if macro == "" {
				return false
			}
			value = value[len(macro):]
			continue
		}
		if value[0] < 33 || value[0] > 126 {
			return false
		}
		value = value[1:]
	}
	return true
}
func spfDomainSpec(value string) bool {
	if value == "" || !spfMacroString(value) {
		return false
	}
	// domain-spec may contain macros and non-hostname DNS labels (e.g. _spf).
	end := strings.TrimSuffix(value, ".")
	if strings.HasSuffix(end, "}") {
		return true
	}
	_, last, ok := strings.Cut(end, ".")
	if !ok {
		last = end
	}
	if i := strings.LastIndexByte(last, '.'); i >= 0 {
		last = last[i+1:]
	}
	if last == "" {
		return false
	}
	letter := false
	for _, c := range last {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			letter = true
		} else if c != '-' && (c < '0' || c > '9') {
			return false
		}
	}
	return letter && last[0] != '-' && last[len(last)-1] != '-'
}
func spfAddressArg(arg string) bool {
	// Strip only a trailing dual-cidr-length; slashes inside a macro remain.
	match := spfCIDR.FindStringSubmatchIndex(arg)
	if match != nil {
		suffix := arg[match[0]:]
		for i, v := range strings.Split(suffix, "/")[1:] {
			if v == "" {
				continue
			}
			n, e := strconv.Atoi(v)
			max := 32
			if i > 0 {
				max = 128
			}
			if e != nil || n > max {
				return false
			}
		}
		arg = arg[:match[0]]
	}
	return arg == "" || strings.HasPrefix(arg, ":") && spfDomainSpec(arg[1:]) && !strings.Contains(strings.Split(arg, "%{")[0], "/")
}

var spfCIDR = regexp.MustCompile(`(/[0-9]+)?(//[0-9]+)?$`)

// MergeSPF authorizes additional literal IP mechanisms ahead of an existing
// policy, preserving its senders, qualifiers, redirect and terminal all.
func MergeSPF(existing, addition string) (string, error) {
	old, err := ParseSPFRecord(existing)
	if err != nil {
		return "", fmt.Errorf("existing SPF needs manual correction: %w", err)
	}
	add, err := ParseSPFRecord(addition)
	if err != nil {
		return "", err
	}
	var extra []string
	for _, term := range add[1:] {
		lower := strings.ToLower(term)
		if lower == "-all" {
			continue
		}
		if !strings.HasPrefix(lower, "ip4:") && !strings.HasPrefix(lower, "ip6:") {
			return "", errors.New("only relay IP additions can be merged automatically")
		}
		if len(old) > 1 && strings.EqualFold(strings.TrimPrefix(old[1], "+"), term) {
			continue
		}
		extra = append(extra, term)
	}
	if len(extra) == 0 {
		return existing, nil
	}
	return strings.Join(append(append([]string{old[0]}, extra...), old[1:]...), " "), nil
}
