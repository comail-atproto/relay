// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestTemplatePool_HasRequiredVariety(t *testing.T) {
	n := templateCount()
	if n < 5 || n > 8 {
		t.Fatalf("template pool has %d bodies, spec requires 5-8 distinct", n)
	}
	// All bodies must be distinct.
	seen := map[string]bool{}
	for i, tpl := range templates {
		if seen[tpl.body] {
			t.Errorf("template %d body is a duplicate", i)
		}
		seen[tpl.body] = true
		if strings.TrimSpace(tpl.body) == "" {
			t.Errorf("template %d has empty body", i)
		}
	}
}

func TestNoTemplateLooksSpammy(t *testing.T) {
	// Warming mail must read as ordinary personal correspondence. None of these
	// bulk/marketing tokens — or the word "warming" itself — may appear.
	banned := []string{
		"unsubscribe", "click here", "buy now", "limited time", "free offer",
		"warming", "warm-up", "warmup", "ip warm", "http://", "https://",
		"viagra", "act now", "100% free",
	}
	for i, tpl := range templates {
		hay := strings.ToLower(tpl.subjectStem + " " + tpl.body)
		for _, b := range banned {
			if strings.Contains(hay, b) {
				t.Errorf("template %d contains banned token %q", i, b)
			}
		}
	}
}

var markerRe = regexp.MustCompile(`\[LH-\d{4}\]`)

func TestSubjectMarker_ConsistentAndInnocuous(t *testing.T) {
	// The marker must be present and consistently formatted across the pool,
	// and must NOT contain the word "warming" (operator-recognizable, but
	// innocuous to any observer).
	for n := 1; n <= templateCount()*2; n++ {
		m := renderMessage(n, time.Now())
		if !markerRe.MatchString(m.Subject) {
			t.Errorf("seq %d subject %q missing [LH-####] marker", n, m.Subject)
		}
		if strings.Contains(strings.ToLower(m.Subject), "warm") {
			t.Errorf("seq %d subject leaks 'warm': %q", n, m.Subject)
		}
		// Marker number must equal the sequence number, zero-padded.
		want := subjectMarker(n)
		if !strings.Contains(m.Subject, want) {
			t.Errorf("seq %d subject %q should contain %q", n, m.Subject, want)
		}
	}
}

func TestRenderMessage_RotatesBodies(t *testing.T) {
	// Consecutive sends within one pool cycle must not repeat a body.
	bodies := map[string]int{}
	for n := 1; n <= templateCount(); n++ {
		m := renderMessage(n, time.Now())
		bodies[m.Body]++
	}
	if len(bodies) != templateCount() {
		t.Errorf("one full cycle produced %d distinct bodies, want %d", len(bodies), templateCount())
	}
	// After a full cycle it wraps — body for n=1 equals body for n=1+count.
	a := renderMessage(1, time.Now())
	b := renderMessage(1+templateCount(), time.Now())
	if a.Body != b.Body {
		t.Error("expected body to repeat after one full pool cycle")
	}
}

func TestRenderMessage_SubstitutesDigestNumber(t *testing.T) {
	// The {{N}} templates (running log / quiet news) should carry the seq number.
	m := renderMessage(4, time.Now()) // "running log, week #{{N}}"
	if !strings.Contains(m.Subject, "week #4") {
		t.Errorf("expected digest number substituted in subject, got %q", m.Subject)
	}
	if strings.Contains(m.Body, "{{N}}") || strings.Contains(m.Subject, "{{N}}") {
		t.Error("unsubstituted {{N}} token leaked into output")
	}
}
