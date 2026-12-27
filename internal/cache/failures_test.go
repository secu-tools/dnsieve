// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package cache

import (
	"strconv"
	"testing"
	"time"
)

func TestFailures_Bounded(t *testing.T) {
	f := NewFailures(time.Second, time.Minute)
	for i := range maxFailures + 10 {
		f.Add(strconv.Itoa(i))
	}
	if len(f.keys) != maxFailures {
		t.Errorf("%d keys remembered, want %d", len(f.keys), maxFailures)
	}
	if !f.Recent(strconv.Itoa(maxFailures + 9)) {
		t.Error("the newest failure is not remembered")
	}
}

func TestFailures_AtTheSameTimeCountOnce(t *testing.T) {
	f := NewFailures(2*time.Second, time.Minute)
	for range 5 {
		f.Add("a")
	}
	if hold := f.keys["a"].hold; hold != 2*time.Second {
		t.Errorf("remembered for %v, want 2s", hold)
	}
}

func TestFailures_NilAndNoKey(t *testing.T) {
	var none *Failures
	none.Add("a")
	none.Clear("a")
	if none.Recent("a") {
		t.Error("a nil Failures remembers a failure")
	}
	f := NewFailures(time.Second, time.Minute)
	f.Add("") // a query that cannot be cached
	if f.Recent("") {
		t.Error("a failure without a key is remembered")
	}
}
