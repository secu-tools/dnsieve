// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package domainlist provides efficient domain matching for whitelist and
// blacklist features. It supports loading domains from files with glob
// patterns, automatic hot-reload via file modification detection, and
// thread-safe concurrent lookups using atomic pointer swaps.
//
// Each DomainList is created with a Mode that controls which AdGuard-style
// rule prefixes are recognised:
//
//   - ModeBlock (blocklist): "||domain^" rules are valid and produce a
//     wildcard entry covering the apex and all subdomains. Lines starting
//     with "@@" (AdGuard exception/allowlist rules) are silently skipped --
//     they are not counted as invalid so the same file can be referenced by
//     both a blocklist and an allowlist without spurious warnings.
//
//   - ModeAllow (allowlist): "@@||domain^" rules are valid and produce the
//     same wildcard entry. Plain "||domain^" lines (blocking rules) are
//     silently skipped for the same reason.
//
// Formats valid in BOTH modes:
//   - "example.com"         exact match only (subdomains NOT matched)
//   - "*.example.com"       matches example.com AND all subdomains
//   - "0.0.0.0 domain"      hosts-file format (exact match)
//   - "127.0.0.1 domain"    hosts-file format (exact match)
//   - Lines starting with # or ! are comments and are silently skipped
//   - Lines starting with [ (e.g. "[Adblock Plus]") are silently skipped
//   - Empty lines are skipped
//   - IDN (internationalized) domains are converted to punycode (xn--)
//   - Everything after ^ in an AdGuard rule is a rule modifier; modifiers
//     are not applicable for DNS-level filtering and are silently ignored
//
// WARNING: plain/wildcard/hosts-file entries (the formats in "BOTH modes"
// above) are loaded by BOTH the blocklist and the allowlist. When a file is
// shared between whitelist.list_files and blacklist.list_files, placing such
// entries in it will unconditionally whitelist those domains: the whitelist
// takes precedence over the blacklist, so they will always resolve via the
// whitelist resolver and will never be blocked. Shared files should contain
// only AdGuard-style rules ("||domain^" and "@@||domain^").
//
// Deduplication:
//   - "*.foo.com" supersedes "foo.com" (wildcard already covers the apex)
//   - "*.example.com" supersedes any narrower wildcard like "*.sub.example.com"
//     and any exact entry like "sub.example.com" at any depth
//   - Deduplication runs hierarchically after all files are loaded
package domainlist

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"
)

// Mode controls which AdGuard-style rule prefixes are recognised when
// loading a domain list. See the package documentation for details.
type Mode int

const (
	// ModeBlock is for blocklists. "||domain^" rules are valid. "@@" lines
	// are silently skipped (not counted as invalid) so the same physical file
	// can be referenced by both a blocklist and an allowlist without warnings.
	// Note: plain/wildcard/hosts-file entries are also valid in ModeBlock but
	// are loaded by ModeAllow too; do not place them in a shared file if
	// blocking those domains is intended (the whitelist takes precedence).
	ModeBlock Mode = iota

	// ModeAllow is for allowlists. "@@||domain^" rules are valid. Plain
	// "||domain^" lines (blocking rules) are silently skipped for the same
	// reason.
	ModeAllow
)

// DomainSet is an immutable snapshot of domain entries optimized for fast
// concurrent lookups. It uses two maps:
//   - exact: domains that match only themselves (no subdomains)
//   - wildcard: domains where the entry AND all subdomains match
type DomainSet struct {
	exact    map[string]struct{}
	wildcard map[string]struct{}
	count    int
}

// EmptySet returns a DomainSet with no entries.
func EmptySet() *DomainSet {
	return &DomainSet{
		exact:    make(map[string]struct{}),
		wildcard: make(map[string]struct{}),
	}
}

// Count returns the total number of domain entries in the set.
func (s *DomainSet) Count() int {
	return s.count
}

// Contains reports whether the given domain matches any entry in the set.
// The domain should be a fully-qualified or bare domain name (trailing dot
// is stripped automatically). Matching is case-insensitive.
//
// Matching rules:
//   - Exact entries match only the domain itself
//   - Wildcard entries (from "*.domain") match the base domain AND all subdomains
func (s *DomainSet) Contains(domain string) bool {
	if s == nil || s.count == 0 {
		return false
	}

	d := normalize(domain)
	if d == "" {
		return false
	}
	// Entries are stored in ACE form (addEntry applies toASCII), but callers
	// hand this method whatever the wire carried. A client may send Unicode
	// labels verbatim, and the cache-invalidation predicate passes the raw
	// cache-key name, so without the same conversion an IDN entry would never
	// match. Pure-ASCII names skip the conversion: toASCII returns them
	// unchanged, and it is measurably expensive on a per-query path.
	if hasNonASCII(d) {
		d = toASCII(d)
	}

	// Check exact match
	if _, ok := s.exact[d]; ok {
		return true
	}

	// Check wildcard: the domain itself or any parent domain in wildcard map
	return s.matchWildcard(d)
}

// matchWildcard walks up the domain hierarchy checking for wildcard matches.
func (s *DomainSet) matchWildcard(d string) bool {
	return domainMatchesWildcard(d, s.wildcard)
}

// hasNonASCII reports whether s contains any byte outside the ASCII range,
// which is the only case where IDN conversion can change the name.
func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// normalize lowercases a domain and strips the trailing dot.
func normalize(domain string) string {
	d := strings.TrimSpace(strings.ToLower(domain))
	d = strings.TrimSuffix(d, ".")
	return d
}

// toASCII converts a domain that may contain Unicode to punycode (ACE form).
// If conversion fails, the input is returned as-is.
func toASCII(domain string) string {
	ace, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return domain
	}
	return ace
}

// ParseReader reads domain entries from r and returns a DomainSet.
// mode controls which AdGuard-style rule prefixes are recognised; see Mode.
func ParseReader(r io.Reader, mode Mode) (*DomainSet, error) {
	exact := make(map[string]struct{})
	wildcard := make(map[string]struct{})

	// ParseReader reports no statistics, so the invalid and dedup counts are
	// not kept.
	if _, _, err := parseLines(r, mode, exact, wildcard, nil); err != nil {
		return nil, fmt.Errorf("scan domain list: %w", err)
	}

	// Hierarchical dedup: remove entries covered by broader wildcards.
	deduplicateHierarchical(exact, wildcard)

	return &DomainSet{
		exact:    exact,
		wildcard: wildcard,
		count:    len(exact) + len(wildcard),
	}, nil
}

// extractDomain parses a single line and returns the domain entry to store,
// or an empty string when the line should not produce an entry.
//
// Mode-specific AdGuard rule handling:
//   - ModeBlock: "||domain^" is valid. "@@" lines are silently skipped
//     (return "", not counted as invalid).
//   - ModeAllow: "@@||domain^" is valid. Plain "||" lines are silently
//     skipped (return "", not counted as invalid).
//
// Everything after ^ in an AdGuard rule is a rule modifier and is ignored.
// The returned value has already passed isValidDomain.
func extractDomain(line string, mode Mode) string {
	// Handle @@ prefix (AdGuard exception/allowlist marker).
	if strings.HasPrefix(line, "@@") {
		if mode == ModeAllow && strings.HasPrefix(line, "@@||") {
			// "@@||domain^" is valid in an allowlist.
			d := parseAdblockDomain(line[4:])
			if d == "" || !isValidDomain(d) {
				return ""
			}
			return "*." + d
		}
		// Any other @@ line: silently skip in both modes. Return "" without
		// incrementing the invalid counter so that a file shared between a
		// blocklist and an allowlist does not produce spurious warnings.
		return ""
	}

	// Handle || prefix (AdGuard block rule marker).
	if strings.HasPrefix(line, "||") {
		if mode == ModeAllow {
			// "||domain^" is a blocking rule; silently skip it in an allowlist.
			return ""
		}
		// ModeBlock: "||domain^[options]" -- strip options, extract domain.
		d := parseAdblockDomain(line[2:])
		if d == "" || !isValidDomain(d) {
			return ""
		}
		return "*." + d
	}

	// Handle inline comments (# after domain)
	if idx := strings.IndexByte(line, '#'); idx > 0 {
		line = strings.TrimSpace(line[:idx])
		if line == "" {
			return ""
		}
	}

	// Hosts-file format: "0.0.0.0 domain" or "127.0.0.1 domain"
	fields := strings.Fields(line)
	if len(fields) >= 2 && isHostsPrefix(fields[0]) {
		d := fields[1]
		if !isValidDomain(d) {
			return ""
		}
		return d
	}

	// Plain domain format (single field)
	if len(fields) == 1 {
		if !isValidDomain(fields[0]) {
			return ""
		}
		return fields[0]
	}

	// Unknown format - skip
	return ""
}

// parseAdblockDomain extracts the domain from the part after "||" in an
// Adblock-format line. It returns "" when the entry contains a URL path
// (beyond DNS capability) or is otherwise malformed.
func parseAdblockDomain(s string) string {
	idx := strings.IndexByte(s, '^')
	if idx < 0 {
		return ""
	}
	domain := s[:idx]
	// Reject path-based rules (URL filtering, not DNS filtering).
	if strings.ContainsAny(domain, "/:?") {
		return ""
	}
	return domain
}

// isHostsPrefix returns true if s is a hosts-file IP prefix.
func isHostsPrefix(s string) bool {
	return s == "0.0.0.0" || s == "127.0.0.1" || s == "::1" || s == "::"
}

// DNS name length limits per RFC 1035 s2.3.4.
const (
	maxDomainLen = 253 // maximum characters in a text-format domain name
	maxLabelLen  = 63  // maximum characters in a single DNS label
)

// isValidDomain returns true when s looks like a syntactically plausible DNS
// label sequence. It accepts plain labels, ACE labels (xn--...), and the
// wildcard prefix "*.". It rejects anything containing non-DNS characters
// such as spaces, slashes, or punctuation other than hyphens and dots.
// It enforces RFC 1035 s2.3.4 length limits: total domain <= 253 chars and
// each label <= 63 chars. It does NOT perform a network lookup.
func isValidDomain(s string) bool {
	if s == "*" {
		return true // global wildcard
	}
	// Strip wildcard prefix for label validation.
	check := s
	if strings.HasPrefix(check, "*.") {
		check = check[2:]
	}
	if check == "" {
		return false
	}
	// Enforce total domain length (RFC 1035 s2.3.4).
	if len(check) > maxDomainLen {
		return false
	}
	for _, label := range strings.Split(check, ".") {
		if label == "" || len(label) > maxLabelLen {
			return false
		}
		for _, r := range label {
			// Allow ASCII letters, digits, hyphens, and any non-ASCII
			// rune (Unicode labels are later IDNA-converted).
			if r > 127 {
				continue
			}
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}

// addEntry normalizes and adds a domain entry to the exact or wildcard map.
// dedup is incremented when an entry is superseded by (or supersedes) a
// wildcard already in the maps. Returns true when an entry was stored.
// Note: full hierarchical deduplication (e.g. removing entries covered by
// a broader wildcard added later) is performed by deduplicateHierarchical.
func addEntry(entry string, exact, wildcard map[string]struct{}, dedup *int) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return false
	}

	// Wildcard entry: *.example.com
	if strings.HasPrefix(entry, "*.") {
		base := entry[2:]
		base = normalize(base)
		base = toASCII(base)
		if base == "" || !strings.Contains(base, ".") {
			return false
		}
		// Skip if a broader ancestor wildcard already covers this one.
		if wildcardCoveredByAncestor(base, wildcard) {
			*dedup++
			return false
		}
		// Remove same-level exact entry: *.foo.com covers foo.com.
		if _, had := exact[base]; had {
			delete(exact, base)
			*dedup++
		}
		wildcard[base] = struct{}{}
		return true
	}

	// Global wildcard.
	if entry == "*" {
		exact["*"] = struct{}{}
		return true
	}

	// Exact match entry.
	d := normalize(entry)
	d = toASCII(d)
	if d == "" {
		return false
	}
	// Skip if any wildcard in the map already covers this domain.
	if domainMatchesWildcard(d, wildcard) {
		*dedup++
		return false
	}
	exact[d] = struct{}{}
	return true
}

// domainMatchesWildcard reports whether domain is matched by any entry in
// the wildcard map. It walks up the label hierarchy: for "sub.example.com"
// it checks wildcard["sub.example.com"] (i.e. *.sub.example.com), then
// wildcard["example.com"] (i.e. *.example.com), then wildcard["com"].
// It backs DomainSet.matchWildcard and is also used during deduplication.
func domainMatchesWildcard(domain string, wildcard map[string]struct{}) bool {
	curr := domain
	for {
		if _, ok := wildcard[curr]; ok {
			return true
		}
		idx := strings.IndexByte(curr, '.')
		if idx < 0 {
			return false
		}
		curr = curr[idx+1:]
	}
}

// wildcardCoveredByAncestor reports whether a wildcard entry with the given
// base is made redundant by a broader wildcard already in the map.
// For example, wildcard "sub.example.com" (i.e. *.sub.example.com)
// is covered if wildcard["example.com"] (i.e. *.example.com) exists.
func wildcardCoveredByAncestor(base string, wildcard map[string]struct{}) bool {
	idx := strings.IndexByte(base, '.')
	if idx < 0 {
		return false
	}
	return domainMatchesWildcard(base[idx+1:], wildcard)
}

// deduplicateHierarchical removes entries from exact and wildcard maps that
// are made redundant by a broader wildcard in the same maps. This handles
// cases where the broader wildcard was added after the narrower entries.
// Returns the number of entries removed.
// It must be called after all entries have been added to the maps.
func deduplicateHierarchical(exact, wildcard map[string]struct{}) int {
	dedup := 0
	// Remove exact entries covered by any wildcard at this level or above.
	for d := range exact {
		if domainMatchesWildcard(d, wildcard) {
			delete(exact, d)
			dedup++
		}
	}
	// Remove wildcard entries covered by a broader ancestor wildcard.
	for base := range wildcard {
		if wildcardCoveredByAncestor(base, wildcard) {
			delete(wildcard, base)
			dedup++
		}
	}
	return dedup
}

// fileState tracks modification time for change detection.
type fileState struct {
	path    string
	modTime time.Time
	size    int64
}

// DomainList is the thread-safe, reloadable wrapper around DomainSet.
// It provides concurrent-safe Contains() via an atomic pointer to the
// current DomainSet, and supports background reload with file change
// detection.
type DomainList struct {
	current  atomic.Pointer[DomainSet]
	patterns []string
	name     string // "whitelist" or "blacklist" for logging
	mode     Mode   // controls which AdGuard-style prefixes are valid

	// Watcher state
	mu         sync.Mutex
	files      []fileState
	cancelFunc context.CancelFunc
	wg         sync.WaitGroup

	// Reload notification callbacks. Protected by reloadMu.
	// Callbacks are called after each successful hot-reload with the new set.
	reloadMu        sync.Mutex
	reloadCallbacks []func(newSet *DomainSet)
}

// LogFunc is the signature for logging callbacks.
type LogFunc func(format string, args ...any)

// loadStats accumulates counters from a load/reload pass.
type loadStats struct {
	invalid int // lines that were syntactically unrecognised
	dedup   int // entries superseded by an existing wildcard (or vice versa)
}

// NewDomainList creates a new DomainList. It does not load any domains
// until Load() is called. mode controls which AdGuard-style rule prefixes
// are recognised; use ModeBlock for blocklists and ModeAllow for allowlists.
func NewDomainList(name string, mode Mode, patterns []string) *DomainList {
	dl := &DomainList{
		patterns: patterns,
		name:     name,
		mode:     mode,
	}
	dl.current.Store(EmptySet())
	return dl
}

// Contains reports whether the domain matches any entry in the current set.
// This is safe for concurrent use from multiple goroutines.
func (dl *DomainList) Contains(domain string) bool {
	return dl.current.Load().Contains(domain)
}

// Count returns the current number of loaded domain entries.
func (dl *DomainList) Count() int {
	return dl.current.Load().Count()
}

// OnReload registers cb to be called after each successful hot-reload with the
// newly loaded DomainSet. Callbacks are invoked synchronously in the watcher
// goroutine after the atomic pointer swap; they must be non-blocking or
// schedule work in their own goroutines.
// Safe to call before or after StartWatcher.
func (dl *DomainList) OnReload(cb func(newSet *DomainSet)) {
	if cb == nil {
		return
	}
	dl.reloadMu.Lock()
	dl.reloadCallbacks = append(dl.reloadCallbacks, cb)
	dl.reloadMu.Unlock()
}

// Load performs the initial load of domain files matching the configured
// glob patterns. logDebug may be nil. Returns the number of domains loaded,
// the number of invalid lines, the number of deduplicated entries, and any
// error.
func (dl *DomainList) Load(logDebug LogFunc) (count, invalid, dedup int, err error) {
	set, files, stats, err := dl.loadFromPatterns(logDebug)
	if err != nil {
		return 0, 0, 0, err
	}
	dl.current.Store(set)
	dl.mu.Lock()
	dl.files = files
	dl.mu.Unlock()
	return set.Count(), stats.invalid, stats.dedup, nil
}

// StartWatcher begins a background goroutine that checks for file changes
// every ttlSeconds and reloads the domain set if modifications are detected.
// logInfo and logWarn are called for informational and warning messages.
// logDebug is called for debug-level messages.
func (dl *DomainList) StartWatcher(ttlSeconds int, logInfo, logWarn, logDebug LogFunc) {
	if ttlSeconds <= 0 {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	dl.cancelFunc = cancel

	dl.wg.Add(1)
	go dl.watchLoop(ctx, time.Duration(ttlSeconds)*time.Second, logInfo, logWarn, logDebug)
}

// Stop cancels the background watcher and waits for it to finish.
func (dl *DomainList) Stop() {
	if dl.cancelFunc != nil {
		dl.cancelFunc()
		dl.wg.Wait()
	}
}

// watchLoop periodically checks for file changes and reloads if needed.
func (dl *DomainList) watchLoop(ctx context.Context, interval time.Duration, logInfo, logWarn, logDebug LogFunc) {
	defer dl.wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			dl.checkAndReload(logInfo, logWarn, logDebug)
		}
	}
}

// checkAndReload detects file changes and triggers a reload if needed.
func (dl *DomainList) checkAndReload(logInfo, logWarn, logDebug LogFunc) {
	changed, reason := dl.detectChanges()
	if !changed {
		logDebug("%s: no file changes detected", dl.name)
		return
	}

	logInfo("%s: file change detected (%s), reloading...", dl.name, reason)
	start := time.Now()

	set, files, stats, err := dl.loadFromPatterns(logDebug)
	if err != nil {
		logWarn("%s: reload failed: %v (keeping previous list)", dl.name, err)
		return
	}

	// Atomic swap - old set becomes garbage collected
	dl.current.Store(set)
	dl.mu.Lock()
	dl.files = files
	dl.mu.Unlock()

	elapsed := time.Since(start)
	msg := fmt.Sprintf("%s: reloaded %d domains", dl.name, set.Count())
	if stats.dedup > 0 {
		msg += fmt.Sprintf(" (%d dedup)", stats.dedup)
	}
	if stats.invalid > 0 {
		msg += fmt.Sprintf(", %d invalid", stats.invalid)
	}
	msg += fmt.Sprintf(" from %d files in %v", len(files), elapsed.Round(time.Millisecond))
	if stats.invalid > 0 {
		logWarn("%s", msg)
	} else {
		logInfo("%s", msg)
	}

	// Notify registered callbacks about the new set.
	// Copy the slice under lock to avoid holding it during callback execution.
	dl.reloadMu.Lock()
	callbacks := make([]func(*DomainSet), len(dl.reloadCallbacks))
	copy(callbacks, dl.reloadCallbacks)
	dl.reloadMu.Unlock()
	for _, cb := range callbacks {
		cb(set)
	}
}

// detectChanges checks if any files have been modified, added, or removed.
func (dl *DomainList) detectChanges() (changed bool, reason string) {
	dl.mu.Lock()
	oldFiles := dl.files
	dl.mu.Unlock()

	// Expand current glob patterns to get current file list
	currentPaths, err := expandGlobs(dl.patterns)
	if err != nil {
		return true, "glob error"
	}

	// Build map of old files for comparison
	oldMap := make(map[string]fileState, len(oldFiles))
	for _, f := range oldFiles {
		oldMap[f.path] = f
	}

	// Check for new or modified files
	currentMap := make(map[string]struct{}, len(currentPaths))
	for _, path := range currentPaths {
		currentMap[path] = struct{}{}
		info, err := os.Stat(path)
		if err != nil {
			return true, fmt.Sprintf("cannot stat %s", filepath.Base(path))
		}
		old, exists := oldMap[path]
		if !exists {
			return true, fmt.Sprintf("new file %s", filepath.Base(path))
		}
		if !info.ModTime().Equal(old.modTime) || info.Size() != old.size {
			return true, fmt.Sprintf("modified %s", filepath.Base(path))
		}
	}

	// Check for deleted files
	for _, f := range oldFiles {
		if _, exists := currentMap[f.path]; !exists {
			return true, fmt.Sprintf("deleted %s", filepath.Base(f.path))
		}
	}

	return false, ""
}

// loadFromPatterns expands glob patterns, reads all matching files, and
// builds a new DomainSet. Returns the set, the file states used for change
// detection, aggregated load statistics, and any error.
// logDebug may be nil.
func (dl *DomainList) loadFromPatterns(logDebug LogFunc) (*DomainSet, []fileState, loadStats, error) {
	paths, err := expandGlobs(dl.patterns)
	if err != nil {
		return nil, nil, loadStats{}, fmt.Errorf("expand glob patterns: %w", err)
	}

	if len(paths) == 0 {
		return EmptySet(), nil, loadStats{}, nil
	}

	exact := make(map[string]struct{})
	wildcard := make(map[string]struct{})
	var files []fileState
	var stats loadStats

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			// File may have been deleted between glob expansion and here.
			// Treat it as gone: skip it and continue loading the other files.
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, loadStats{}, fmt.Errorf("stat %s: %w", path, err)
		}

		fileInvalid, fileDedup, err := loadFile(path, dl.mode, exact, wildcard, logDebug)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, loadStats{}, fmt.Errorf("load %s: %w", path, err)
		}
		stats.invalid += fileInvalid
		stats.dedup += fileDedup

		files = append(files, fileState{
			path:    path,
			modTime: info.ModTime(),
			size:    info.Size(),
		})
	}

	// Hierarchical dedup: remove entries covered by any ancestor wildcard.
	// This handles cases where the broader wildcard was added after narrower
	// entries (across files or within the same file).
	stats.dedup += deduplicateHierarchical(exact, wildcard)

	set := &DomainSet{
		exact:    exact,
		wildcard: wildcard,
		count:    len(exact) + len(wildcard),
	}
	return set, files, stats, nil
}

// loadFile reads a single domain list file into the provided maps.
// mode controls which AdGuard-style prefixes are recognised.
// Returns counts of invalid lines and deduplicated entries.
// logDebug may be nil; when non-nil each invalid line is logged with its
// line number and content.
func loadFile(path string, mode Mode, exact, wildcard map[string]struct{}, logDebug LogFunc) (invalid, dedup int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	var onInvalid func(lineNum int, line string)
	if logDebug != nil {
		base := filepath.Base(path)
		onInvalid = func(lineNum int, line string) {
			logDebug("%s: line %d invalid, skipping: %q", base, lineNum, line)
		}
	}
	return parseLines(f, mode, exact, wildcard, onInvalid)
}

// parseLines reads domain entries from r into the provided maps. It is the
// single parser behind both ParseReader and file loading. onInvalid may be
// nil; when non-nil it is called for each line that is neither a domain, a
// comment, nor a silently skipped rule.
func parseLines(r io.Reader, mode Mode, exact, wildcard map[string]struct{}, onInvalid func(lineNum int, line string)) (invalid, dedup int, err error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, scannerBufSize), scannerBufSize)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		// Silently skip [Adblock Plus] and similar filter-list headers.
		if line[0] == '[' {
			continue
		}

		domain := extractDomain(line, mode)
		if domain == "" {
			// extractDomain returns "" for two reasons:
			// 1. Silently skipped lines (@@... in ModeBlock, ||... in ModeAllow)
			//    -- these are not invalid, so we only count truly unrecognised
			//    lines as invalid.
			// 2. Genuinely unrecognised/malformed lines.
			//
			// To distinguish them without adding a second return value, check
			// the prefix: if the line starts with @@ or (in ModeAllow) ||, it
			// was silently skipped.
			if isSilentlySkipped(line, mode) {
				continue
			}
			invalid++
			if onInvalid != nil {
				onInvalid(lineNum, line)
			}
			continue
		}

		addEntry(domain, exact, wildcard, &dedup)
	}

	return invalid, dedup, scanner.Err()
}

// isSilentlySkipped reports whether a line that produced no domain from
// extractDomain should be considered a silent skip (not an invalid entry).
//
// Silent-skip rules:
//   - ModeBlock: any line beginning with "@@" is an allowlist rule; skip it
//     without warning so the same file can be referenced by both modes.
//   - ModeAllow: any line beginning with "||" (but NOT "@@||") is a blocking
//     rule; skip it without warning for the same reason.
//   - ModeAllow: a line beginning with "@@" but NOT "@@||" is an unrecognised
//     @@ format; skip it silently.
//   - ModeAllow, "@@||...": extractDomain validates the domain and returns ""
//     only when the domain is malformed. That IS a genuinely invalid entry and
//     must NOT be silently skipped so the user sees a warning.
func isSilentlySkipped(line string, mode Mode) bool {
	if strings.HasPrefix(line, "@@") {
		if mode == ModeAllow && strings.HasPrefix(line, "@@||") {
			// "@@||" is the valid allowlist prefix in ModeAllow. If
			// extractDomain returned "" for it the domain part was malformed
			// (e.g. "@@||bad!domain^"). Count it as invalid so the user is
			// warned, rather than hiding the typo.
			return false
		}
		// All other @@ lines (ModeBlock: any @@; ModeAllow: @@ without ||)
		// are silently skipped because they belong to the other mode or are
		// an unrecognised @@ variant.
		return true
	}
	if mode == ModeAllow && strings.HasPrefix(line, "||") {
		// "||domain^" is a blocking rule; silently skipped in allowlists.
		return true
	}
	return false
}

// expandGlobs takes a list of glob patterns and returns all matching file
// paths, deduplicated and sorted.
func expandGlobs(patterns []string) ([]string, error) {
	seen := make(map[string]struct{})
	var result []string

	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid glob %q: %w", pattern, err)
		}
		for _, m := range matches {
			// Only include regular files
			info, err := os.Stat(m)
			if err != nil || info.IsDir() {
				continue
			}
			abs, err := filepath.Abs(m)
			if err != nil {
				abs = m
			}
			if _, ok := seen[abs]; !ok {
				seen[abs] = struct{}{}
				result = append(result, abs)
			}
		}
	}
	return result, nil
}

// LargeListThreshold is the number of domains above which a warning is logged.
const LargeListThreshold = 100000

// scannerBufSize is the maximum line length supported by the scanner.
// 1 MB is generous enough for any realistic domain list line.
const scannerBufSize = 1 << 20 // 1 MB
