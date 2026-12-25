// Package nist_pqc is the MVP classification ruleset for crypto inventory.
//
// Plain language: NIST PQC is NIST's family of quantum-resistant public-key
// standards (ML-KEM, ML-DSA, SLH-DSA, …). Detectors emit facts. This pack
// identifies those facts against published algorithm names, then labels
// classical public-key usage as migration planning debt. It does not claim
// urgent “quantum risk right now.”
//
// CNSA 1.0/2.0 is a *different* NSA suite for National Security Systems — it
// overlaps NIST PQC but is not a subset. CNSA tagging is a later enterprise
// phase; this package leaves compliance_tags empty.
package nist_pqc

import (
	"fmt"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/algorithm"
	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

const (
	rulesetID      = "nist_pqc"
	rulesetVersion = "0.2.0"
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
	id := algorithm.Identify(fact.CryptoName, fact.ParamSet, fact.Primitive)
	shown := displayIdentity(fact, id)

	switch id.Role {
	case algorithm.RoleHybridTransition:
		classical := nullIfEmpty(id.ClassicalPart, "a classical component")
		pqc := nullIfEmpty(id.PQCPart, "a NIST PQC component")
		return rules.Verdict{
			Readiness: rules.VerdictConditionallyReady,
			Title:     fmt.Sprintf("%s in inventory — hybrid transition (classical component remains)", shown),
			Rationale: fmt.Sprintf(
				"%s combines %s with classical %s. This is a migration-planning transition in the inventory: the classical component is still present, so the row is not finished PQC replacement and not an urgent vulnerability claim.",
				shown, pqc, classical,
			),
			ComplianceTags: []string{},
		}
	case algorithm.RoleNISTPQC:
		paramNote := ""
		if id.ParameterSet != "" {
			paramNote = " Parameter set " + id.ParameterSet + " is kept as its own inventory row."
		}
		earlier := ""
		if id.EarlierName != "" {
			earlier = fmt.Sprintf(" %s is an earlier name for this family.", id.EarlierName)
		}
		return rules.Verdict{
			Readiness: rules.VerdictPQCReady,
			Title:     fmt.Sprintf("%s matches NIST PQC naming in inventory", shown),
			Rationale: fmt.Sprintf(
				"%s looks like a NIST-standardized PQC algorithm/parameter set.%s%s This names the algorithm in inventory; it is not a CNSA verdict.",
				shown, paramNote, earlier,
			),
			ComplianceTags: []string{},
		}
	case algorithm.RoleClassicalPublicKey:
		return rules.Verdict{
			Readiness: rules.VerdictNotPQCReady,
			Title:     fmt.Sprintf("%s in inventory — classical public-key (migration planning)", shown),
			Rationale: fmt.Sprintf(
				"%s (%s) is classical public-key cryptography in the inventory. Under the NIST PQC classification this is migration debt to plan against (e.g. toward ML-KEM, ML-DSA, SLH-DSA) — not an urgent vulnerability claim.",
				shown, nullIfEmpty(firstParam(id, fact), "unspecified parameters"),
			),
			ComplianceTags: []string{},
		}
	case algorithm.RoleInformational:
		return rules.Verdict{
			Readiness: rules.VerdictInformational,
			Title:     fmt.Sprintf("%s recorded for inventory (not a public-key migration item)", shown),
			Rationale: fmt.Sprintf(
				"%s is classical symmetric/hash/KDF (or a crypto library hint). Kept in the inventory for completeness; NIST PQC classification focuses on public-key migration candidates.",
				shown,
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

func displayIdentity(fact rules.Fact, id algorithm.Identity) string {
	name := id.Name
	if name == "" {
		name = displayName(fact)
	}
	param := id.ParameterSet
	if param == "" {
		param = fact.ParamSet
	}
	if param != "" && !strings.EqualFold(name, param) {
		return fmt.Sprintf("%s/%s", name, param)
	}
	if name != "" {
		return name
	}
	return displayName(fact)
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

func firstParam(id algorithm.Identity, fact rules.Fact) string {
	if id.ParameterSet != "" {
		return id.ParameterSet
	}
	return fact.ParamSet
}

func nullIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// Interface guard.
var _ rules.Ruleset = (*Rules)(nil)
