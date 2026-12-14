// Package rules defines the facts → verdicts boundary.
//
// Detectors emit Facts (what crypto was found). Versioned policy packs
// (e.g. nist_pqc) classify inventory items for migration planning under a
// NIST PQC lens. Enum values stay stable for consumers; UI/CLI presentation
// should lead with inventory + migration debt, not urgent risk.
// CNSA packs will plug in later without changing detectors.
package rules

// ReadinessVerdict is the MVP classification vocabulary (NIST PQC lens).
// Keep wire values stable; map to friendlier labels in UI/CLI display.
type ReadinessVerdict string

const (
	VerdictPQCReady           ReadinessVerdict = "pqc_ready"
	VerdictNotPQCReady        ReadinessVerdict = "not_pqc_ready"
	VerdictConditionallyReady ReadinessVerdict = "conditionally_ready"
	VerdictUnknown            ReadinessVerdict = "unknown"
	VerdictInformational      ReadinessVerdict = "informational"
)

// Fact is detector output consumed by a ruleset (no policy yet).
type Fact struct {
	CryptoName string
	Primitive  string
	ParamSet   string
	Surface    string
	Signals    map[string]string
}

// Verdict is a ruleset judgment about a Fact.
type Verdict struct {
	Readiness ReadinessVerdict
	Title     string
	Rationale string
	// ComplianceTags stay empty under nist_pqc MVP; CNSA fills them later.
	ComplianceTags []string
}

// Ruleset is a versioned policy pack.
type Ruleset interface {
	ID() string
	Version() string
	Evaluate(fact Fact) Verdict
}
