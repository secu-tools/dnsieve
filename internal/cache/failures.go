// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package cache

import (
	"sync"
	"time"
)

// maxFailures bounds the failed lookups remembered at once (RFC 9520 section
// 3.2: limit the memory given to them).
const maxFailures = 4096

// Failures remembers lookups that got no usable answer, by cache key (see
// Cache.Key), so that the same query is not sent again right away (RFC 9520
// section 3.2). A failure is remembered for first, twice as long after each
// further failure in a row, and never longer than limit.
//
// It is no part of the Cache: a failure replaces no answer, and is not a
// block. A nil *Failures remembers nothing.
type Failures struct {
	first, limit time.Duration

	mu   sync.Mutex
	keys map[string]failure
}

// failure is one remembered lookup.
type failure struct {
	until time.Time
	hold  time.Duration // how long it is remembered
}

// NewFailures returns an empty Failures.
func NewFailures(first, limit time.Duration) *Failures {
	return &Failures{first: min(first, limit), limit: limit, keys: make(map[string]failure)}
}

// Recent reports whether the lookup of key failed so recently that it must
// not be repeated yet.
func (f *Failures) Recent(key string) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return time.Now().Before(f.keys[key].until)
}

// Add records that the lookup of key failed. It follows the one before in a
// row unless that was forgotten more than limit ago. One that comes while the
// last is remembered is of a lookup made at the same time, and changes nothing.
func (f *Failures) Add(key string) {
	if f == nil || key == "" {
		return
	}
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	hold := f.first
	last, known := f.keys[key]
	switch {
	case known && now.Before(last.until):
		return
	case known && now.Before(last.until.Add(f.limit)):
		hold = min(2*last.hold, f.limit)
	case !known && len(f.keys) >= maxFailures:
		for k := range f.keys {
			delete(f.keys, k)
			break
		}
	}
	f.keys[key] = failure{until: now.Add(hold), hold: hold}
}

// Clear forgets the failures of key: a lookup of it got an answer.
func (f *Failures) Clear(key string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	delete(f.keys, key)
	f.mu.Unlock()
}
