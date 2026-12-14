// Package nist_pqc is the MVP classification ruleset for crypto inventory.
//
// Plain language: NIST PQC is NIST's family of quantum-resistant public-key
// standards (ML-KEM, ML-DSA, SLH-DSA, …). This pack inventories classical
// public-key usage (RSA, ECDSA, …) as migration planning debt under that
// classification and recognizes known NIST PQC names. It does not claim
// urgent “quantum risk right now.”
//
// CNSA 1.0/2.0 is a *different* NSA suite for National Security Systems — it
// overlaps NIST PQC but is not a subset. CNSA tagging is a later enterprise
// phase; this package leaves compliance_tags empty.
package nist_pqc

import (
	"fmt"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

const (
	rulesetID      = "nist_pqc"
	rulesetVersion = "0.1.0"
)

// Rules implements rules.Ruleset for NIST PQC inventory classification.
type Rules struct{}

// New returns the versioned nist_pqc pack.
func New() *Rules { return &Rules{} }

func (r *Rules) ID() string      { return rulesetID }
func (r *Rules) Version() string { return rulesetVersion }

// Evaluate maps a crypto Fact to a NIST PQC inventory Verdict.
// Enum values (e.g. not_pqc_ready) stay stable for schema consumers; titles
// and rationales describe inventory + migration planning, not CVE urgency.
func (r *Rules) Evaluate(fact rules.Fact) rules.Verdict {
	name := strings.ToUpper(strings.TrimSpace(fact.CryptoName))
	param := strings.ToUpper(strings.TrimSpace(fact.ParamSet))
	prim := strings.ToLower(strings.TrimSpace(fact.Primitive))

	switch {
	case isClassicalPublicKeyMigrationCandidate(name, param):
		return rules.Verdict{
			Readiness: rules.VerdictNotPQCReady,
			Title:     fmt.Sprintf("%s in inventory — classical public-key (migration planning)", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s (%s) is classical public-key cryptography in the inventory. Under the NIST PQC classification this is migration debt to plan against (e.g. toward ML-KEM, ML-DSA, SLH-DSA) — not an urgent vulnerability claim.",
				displayName(fact), nullIfEmpty(fact.ParamSet, "unspecified parameters"),
			),
			ComplianceTags: []string{},
		}
	case isNISTPQC(name, param):
		return rules.Verdict{
			Readiness: rules.VerdictPQCReady,
			Title:     fmt.Sprintf("%s matches NIST PQC naming in inventory", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s looks like a NIST-standardized PQC algorithm/parameter set. Full parameter validation may tighten in later ruleset versions.",
				displayName(fact),
			),
			ComplianceTags: []string{},
		}
	case isInformationalClassical(name, param, prim):
		return rules.Verdict{
			Readiness: rules.VerdictInformational,
			Title:     fmt.Sprintf("%s recorded for inventory (not a public-key migration item)", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s is classical symmetric/hash/KDF (or a crypto library hint). Kept in the inventory for completeness; NIST PQC classification focuses on public-key migration candidates.",
				displayName(fact),
			),
			ComplianceTags: []string{},
		}
	default:
		return rules.Verdict{
			Readiness:      rules.VerdictUnknown,
			Title:          fmt.Sprintf("Unrecognized crypto %q — needs inventory review", displayName(fact)),
			Rationale:      "Ruleset could not classify this fact with current heuristics. Enrich detector signals or extend nist_pqc mappings for the inventory.",
			ComplianceTags: []string{},
		}
	}
}

func displayName(fact rules.Fact) string {
	if fact.ParamSet != "" && !strings.EqualFold(fact.CryptoName, fact.ParamSet) {
		return fmt.Sprintf("%s/%s", fact.CryptoName, fact.ParamSet)
	}
	if fact.CryptoName != "" {
		return fact.CryptoName
	}
	return "unknown"
}

func nullIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func isClassicalPublicKeyMigrationCandidate(name, param string) bool {
	needles := []string{
		"RSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
		"ECDSA", "ECDH", "ECDHE", "ES256", "ES384", "ES512",
		"DSA", "ED25519", "ED448", "X25519", "X448", "SECP256", "P-256", "P-384", "P-521",
	}
	blob := name + " " + param
	for _, n := range needles {
		if strings.Contains(blob, n) {
			return true
		}
	}
	return false
}

func isNISTPQC(name, param string) bool {
	needles := []string{
		"ML-KEM", "MLKEM", "KYBER",
		"ML-DSA", "MLDSA", "DILITHIUM",
		"SLH-DSA", "SLHDSA", "SPHINCS",
		"FN-DSA", "FNDSA", "FALCON",
	}
	blob := name + " " + param
	for _, n := range needles {
		if strings.Contains(blob, n) {
			return true
		}
	}
	return false
}

func isInformationalClassical(name, param, prim string) bool {
	switch prim {
	case "symmetric", "hash", "kdf", "library":
		return true
	}
	needles := []string{
		"AES", "AES-GCM", "AES/GCM", "CHACHA", "SHA-256", "SHA256", "SHA-384", "SHA-512",
		"BCRYPT", "ARGON2", "SCRYPT", "PBKDF", "HMAC",
		"CRYPTOGRAPHY", "BOUNCYCASTLE", "CRYPTO-JS", "LIBSODIUM", "NODE-FORGE",
		"JWT", "WEBCRYPTO",
	}
	blob := name + " " + param
	for _, n := range needles {
		if strings.Contains(blob, n) {
			return true
		}
	}
	return false
}

// Interface guard.
var _ rules.Ruleset = (*Rules)(nil)
