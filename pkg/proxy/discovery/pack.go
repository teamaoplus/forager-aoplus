package discovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Pack is a versioned set of collection commands, signed unless the datasource
// runs without a pack key. The forager binary carries no per-distro logic: it
// verifies the signature (when a key is configured), evaluates each
// collector's `when` guard against facts probed from the host, and runs the
// commands verbatim. Adding a distro or fixing a command ships as a new pack
// version, never a new binary.
type Pack struct {
	Version    int         `yaml:"version"`
	Kind       string      `yaml:"kind"` // inventory (probe/remediation reserved for later tracks)
	Collectors []Collector `yaml:"collectors"`

	// Signature is base64 Ed25519 over the pack body: the document with the
	// signature line removed. Excluded from the signed bytes itself.
	Signature string `yaml:"signature"`
}

// Collector is one command to run on a matching host.
type Collector struct {
	ID      string `yaml:"id"`
	Purpose string `yaml:"purpose,omitempty"` // inventory (default) or runtime
	When    string `yaml:"when,omitempty"`    // empty = run on every host
	Cmd     string `yaml:"cmd"`

	expr *whenExpr // parsed once at pack validation time to avoid per-host re-parsing
}

// KindInventory is the only pack kind Phase 0 executes.
const KindInventory = "inventory"

const (
	PurposeInventory = "inventory"
	PurposeRuntime   = "runtime"
)

// maxPackBytes bounds a fetched pack before parsing.
const maxPackBytes = 1 << 20 // 1MB

// ParseAndVerify parses a YAML pack and checks its Ed25519 signature against
// pubKey. Any failure means the pack does not run: an unverified pack is
// indistinguishable from an attacker-supplied one.
func ParseAndVerify(raw []byte, pubKey ed25519.PublicKey) (*Pack, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty pack")
	}
	if len(raw) > maxPackBytes {
		return nil, fmt.Errorf("pack too large: %d bytes (max %d)", len(raw), maxPackBytes)
	}

	// Checked before parsing: splitSignatureLine extracts the signed payload body
	// and counts top-level signature lines in a single pass to avoid duplicate
	// regex line parsing.
	signedBody, n := splitSignatureLine(raw)
	if n != 1 {
		return nil, fmt.Errorf("pack must contain exactly one top-level signature line, found %d", n)
	}

	var p Pack
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parsing pack: %w", err)
	}

	if len(pubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pack verification requires an Ed25519 public key")
	}
	if p.Signature == "" {
		return nil, fmt.Errorf("pack is unsigned")
	}
	sig, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return nil, fmt.Errorf("pack signature is not valid base64: %w", err)
	}
	if !ed25519.Verify(pubKey, signedBody, sig) {
		return nil, fmt.Errorf("pack signature verification failed")
	}

	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseUnverified parses and validates a pack without checking its signature.
// It is for a datasource with no pack key configured; the caller decides that
// unsigned packs are acceptable. Everything except the signature is checked
// exactly as ParseAndVerify does: size, YAML, a positive version, the kind,
// and every collector. A signature line, if present, is ignored.
func ParseUnverified(raw []byte) (*Pack, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty pack")
	}
	if len(raw) > maxPackBytes {
		return nil, fmt.Errorf("pack too large: %d bytes (max %d)", len(raw), maxPackBytes)
	}

	var p Pack
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parsing pack: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// SignedBytes returns the bytes a signature covers: the pack document with
// its top-level `signature:` line removed, trailing whitespace trimmed.
// Publishers sign this; verifiers reconstruct it. Keeping the signature inside
// the same document (rather than a detached file) means a pack cannot be
// separated from its signature in transit or on disk. Trailing whitespace is
// normalized so that appending the signature line — which necessarily changes
// the document's tail — does not invalidate the signature.
// Line endings are normalized to \n first: packs are text files that travel
// through git checkouts, editors and HTTP, any of which may rewrite CRLF.
// Without this, a pack signed on one platform fails verification on another
// for a reason that looks identical to tampering.
//
// Exactly one top-level signature line may be removed — see countSignatureLines
// for why that matters.
func SignedBytes(raw []byte) []byte {
	body, _ := splitSignatureLine(raw)
	return body
}

// signatureLine matches a top-level `signature:` key. Anchored at column 0 so
// indented lines — which is where a YAML scalar's continuation lives — are
// never removed, and tolerant of space before the colon, which YAML accepts as
// the same key.
var signatureLine = regexp.MustCompile(`^signature[ \t]*:`)

// splitSignatureLine returns the bytes a signature covers and how many
// signature lines were removed.
func splitSignatureLine(raw []byte) ([]byte, int) {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	lines := strings.Split(normalized, "\n")
	kept := make([]string, 0, len(lines))
	removed := 0
	for _, line := range lines {
		if signatureLine.MatchString(line) {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	return []byte(strings.TrimRight(strings.Join(kept, "\n"), " \t\n")), removed
}

// countSignatureLines reports how many top-level signature lines a document
// contains.
//
// This has to be exactly one. Because verification removes these lines before
// checking the signature, any line the stripper removes is a line an attacker
// could add or alter without invalidating the signature. Today a second one
// happens to be caught downstream — the YAML parser rejects the duplicate key
// — but that is a property of the parser, not a guarantee this package makes,
// and the signature check must not depend on it.
func countSignatureLines(raw []byte) int {
	_, removed := splitSignatureLine(raw)
	return removed
}

func (p *Pack) validate() error {
	if p.Version <= 0 {
		return fmt.Errorf("pack version must be positive, got %d", p.Version)
	}
	if p.Kind != KindInventory {
		return fmt.Errorf("unsupported pack kind %q (this build runs %q packs only)", p.Kind, KindInventory)
	}
	if len(p.Collectors) == 0 {
		return fmt.Errorf("pack has no collectors")
	}

	seen := make(map[string]bool, len(p.Collectors))
	for i := range p.Collectors {
		c := &p.Collectors[i]
		if c.ID == "" {
			return fmt.Errorf("collector %d has no id", i)
		}
		if seen[c.ID] {
			return fmt.Errorf("duplicate collector id %q", c.ID)
		}
		seen[c.ID] = true

		if c.Purpose == "" {
			c.Purpose = PurposeInventory
		}
		if c.Purpose != PurposeInventory && c.Purpose != PurposeRuntime {
			return fmt.Errorf("collector %q has unsupported purpose %q", c.ID, c.Purpose)
		}

		if strings.TrimSpace(c.Cmd) == "" {
			return fmt.Errorf("collector %q has no cmd", c.ID)
		}
		// Reject unparseable guards at load time rather than per host, so a
		// malformed pack fails once and loudly. Cache the parsed expression to
		// avoid re-parsing guards on every host during inventory sweeps.
		if c.When != "" {
			expr, err := parseWhen(c.When)
			if err != nil {
				return fmt.Errorf("collector %q: %w", c.ID, err)
			}
			c.expr = expr
		}
	}
	return nil
}

// Select returns the collectors whose `when` guard matches the given facts,
// in pack order. A guard referencing an unknown fact does not match — see
// evalWhen.
func (p *Pack) Select(facts map[string]string) ([]Collector, []SkippedCollector) {
	return p.SelectPurpose(facts, PurposeInventory)
}

// SelectPurpose returns matching collectors for one explicitly requested purpose.
// Empty purpose defaults to inventory for backward compatibility.
func (p *Pack) SelectPurpose(facts map[string]string, purpose string) ([]Collector, []SkippedCollector) {
	if purpose == "" {
		purpose = PurposeInventory
	}
	run := make([]Collector, 0, len(p.Collectors))
	var skipped []SkippedCollector

	for _, c := range p.Collectors {
		collectorPurpose := c.Purpose
		if collectorPurpose == "" {
			collectorPurpose = PurposeInventory
		}
		if collectorPurpose != purpose {
			continue
		}
		if c.When == "" {
			run = append(run, c)
			continue
		}
		expr := c.expr
		if expr == nil {
			var err error
			expr, err = parseWhen(c.When)
			if err != nil {
				// validate() already rejected these; defensive.
				skipped = append(skipped, SkippedCollector{ID: c.ID, Reason: err.Error()})
				continue
			}
		}
		match, err := expr.eval(facts)
		if err != nil {
			skipped = append(skipped, SkippedCollector{ID: c.ID, Reason: err.Error()})
			continue
		}
		if match {
			run = append(run, c)
		}
	}
	return run, skipped
}

// SkippedCollector records a collector that could not be evaluated. Skips are
// reported rather than silently dropped: a guard we cannot evaluate is a gap
// in the inventory, and the server must be able to see it.
type SkippedCollector struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}
