// Package nist_pqc is the MVP readiness ruleset.
//
// Plain language: NIST PQC is NIST's family of quantum-resistant public-key
// standards (ML-KEM, ML-DSA, SLH-DSA, …). This pack flags classical public-key
// usage (RSA, ECDSA, …) as not PQC-ready and recognizes known NIST PQC names.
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

// Rules implements rules.Ruleset for NIST PQC readiness.
type Rules struct{}

// New returns the versioned nist_pqc pack.
func New() *Rules { return &Rules{} }

func (r *Rules) ID() string      { return rulesetID }
func (r *Rules) Version() string { return rulesetVersion }

// Evaluate maps a crypto Fact to a NIST PQC readiness Verdict.
func (r *Rules) Evaluate(fact rules.Fact) rules.Verdict {
	name := strings.ToUpper(strings.TrimSpace(fact.CryptoName))
	param := strings.ToUpper(strings.TrimSpace(fact.ParamSet))
	prim := strings.ToLower(strings.TrimSpace(fact.Primitive))

	switch {
	case isQuantumVulnerablePublicKey(name, param):
		return rules.Verdict{
			Readiness: rules.VerdictNotPQCReady,
			Title:     fmt.Sprintf("%s is quantum-vulnerable under NIST PQC policy", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s (%s) is classical public-key cryptography. Shor's algorithm would break it at sufficient scale; migrate toward NIST PQC primitives (e.g. ML-KEM, ML-DSA, SLH-DSA).",
				displayName(fact), nullIfEmpty(fact.ParamSet, "unspecified parameters"),
			),
			ComplianceTags: []string{},
		}
	case isNISTPQC(name, param):
		return rules.Verdict{
			Readiness: rules.VerdictPQCReady,
			Title:     fmt.Sprintf("%s aligns with NIST PQC naming", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s looks like a NIST-standardized PQC algorithm/parameter set. Full parameter validation may tighten in later ruleset versions.",
				displayName(fact),
			),
			ComplianceTags: []string{},
		}
	case isInformationalClassical(name, param, prim):
		return rules.Verdict{
			Readiness: rules.VerdictInformational,
			Title:     fmt.Sprintf("%s is classical (not a NIST PQC public-key concern)", displayName(fact)),
			Rationale: fmt.Sprintf(
				"%s is classical symmetric/hash/KDF (or a crypto library hint). NIST PQC readiness primarily targets quantum-vulnerable public-key schemes; this is recorded for inventory.",
				displayName(fact),
			),
			ComplianceTags: []string{},
		}
	default:
		return rules.Verdict{
			Readiness:      rules.VerdictUnknown,
			Title:          fmt.Sprintf("Unrecognized crypto %q", displayName(fact)),
			Rationale:      "Ruleset could not classify this fact with current heuristics. Enrich detector signals or extend nist_pqc mappings.",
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

func isQuantumVulnerablePublicKey(name, param string) bool {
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
