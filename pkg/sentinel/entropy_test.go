// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"math"
	"testing"
)

func TestShannonEntropyEmpty(t *testing.T) {
	if got := shannonEntropy([]int64{}); got != 0 {
		t.Errorf("empty input: got %v, want 0", got)
	}
	if got := shannonEntropy([]int64{0, 0, 0}); got != 0 {
		t.Errorf("all-zero input: got %v, want 0", got)
	}
}

func TestShannonEntropyUniform(t *testing.T) {
	// Uniform distribution over 4 bins has entropy log2(4) = 2.
	got := shannonEntropy([]int64{10, 10, 10, 10})
	if math.Abs(got-2.0) > 1e-9 {
		t.Errorf("uniform 4-bin: got %v, want 2.0", got)
	}
	// Uniform over 8 bins = 3.
	got = shannonEntropy([]int64{1, 1, 1, 1, 1, 1, 1, 1})
	if math.Abs(got-3.0) > 1e-9 {
		t.Errorf("uniform 8-bin: got %v, want 3.0", got)
	}
}

func TestShannonEntropyConcentrated(t *testing.T) {
	// Almost-all-mass in one bin → near-zero entropy.
	got := shannonEntropy([]int64{99, 1})
	if got >= 0.5 {
		t.Errorf("99-vs-1 concentrated: got %v, want <0.5", got)
	}
	// Single bin → exactly zero.
	got = shannonEntropy([]int64{42})
	if got != 0 {
		t.Errorf("single bin: got %v, want 0", got)
	}
}

func TestShannonEntropyIsSymmetric(t *testing.T) {
	// Entropy must not depend on order.
	a := shannonEntropy([]int64{3, 5, 7})
	b := shannonEntropy([]int64{7, 3, 5})
	if math.Abs(a-b) > 1e-12 {
		t.Errorf("entropy is not symmetric: %v vs %v", a, b)
	}
}

func TestRecipientDomainCounts(t *testing.T) {
	in := map[string]int64{
		"gmail.com":   100,
		"yahoo.com":   3,
		"example.org": 7,
	}
	out := recipientDomainCounts(in)
	if len(out) != 3 {
		t.Fatalf("got %d counts, want 3", len(out))
	}
	// Sum check (order is non-deterministic from a map).
	var sum int64
	for _, c := range out {
		sum += c
	}
	if sum != 110 {
		t.Errorf("sum = %d, want 110", sum)
	}
}
