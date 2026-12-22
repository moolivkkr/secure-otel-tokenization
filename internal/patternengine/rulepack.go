package patternengine

import (
	"bytes"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// RulePack is a versioned set of rules (FR-REDACT-02), allow-list entries (FR-REDACT-03) and
// suppression rules. Field names after `class` follow the Vertix DLP composer schema (Pattern,
// PatternConditionConfig, ProximityConditionConfig, SuppressionRule), so composer content maps
// across field for field. Fields that cannot be evaluated on telemetry are rejected, never
// ignored.
type RulePack struct {
	Name         string            `yaml:"name"`
	Version      string            `yaml:"version"`
	Rules        []RuleSpec        `yaml:"rules"`
	Allow        []AllowSpec       `yaml:"allow"`
	Suppressions []SuppressionSpec `yaml:"suppressions"`
}

// RuleSpec is one detection rule. If Regex has a capture group named "secret", only that group is
// redacted (e.g. the value in "password=..."); otherwise the whole match is.
type RuleSpec struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Regex       string   `yaml:"regex"`
	Validator   string   `yaml:"validator"`   // luhn | card | iban | us_ssn | entropy
	MinEntropy  float64  `yaml:"min_entropy"` // bits per byte, with validator: entropy
	Action      string   `yaml:"action"`      // mask (default) | hash | tokenize
	Replacement string   `yaml:"replacement"` // mask text; default "[REDACTED:<id>]"
	Scope       []string `yaml:"scope"`       // default: all scopes
	Class       string   `yaml:"class"`       // data class for tokenize keys; default: the id

	// False-positive checks, run on each candidate match after the regex (falsepositive.go).
	// IgnoreExpressions and ExcludeExpressions (composer Pattern) are one list: the match is
	// dropped when any of them finds a match in the matched text (unanchored, as written).
	IgnoreExpressions  []string `yaml:"ignore_expressions"`
	ExcludeExpressions []string `yaml:"exclude_expressions"`
	// Text filters on the matched text, case-sensitive: any-of within a list, all lists ANDed.
	MatchStartsWith  []string `yaml:"match_starts_with"`
	MatchEndsWith    []string `yaml:"match_ends_with"`
	MatchContains    []string `yaml:"match_contains"`
	MatchNotContains []string `yaml:"match_not_contains"`
	// WholeWordOnly drops a match whose neighbouring bytes are word bytes [A-Za-z0-9_], so
	// 123456789 inside 123456789012 is not a match.
	WholeWordOnly   bool           `yaml:"whole_word_only"`
	Proximity       *ProximitySpec `yaml:"proximity"`
	SuppressionRefs []string       `yaml:"suppression_refs"` // ids of SuppressionSpecs, any pack
}

// ProximitySpec requires context near a match, or vetoes it (composer ProximityConditionConfig).
// Redaction decides per match, so composer's score_boost and negative_score_penalty have no
// meaning here: context_required makes context a condition, negative keywords disqualify.
type ProximitySpec struct {
	ContextKeywords  []string `yaml:"context_keywords"`
	DistanceChars    int      `yaml:"distance_chars"`   // bytes from the match edges; default 300
	SearchDirection  string   `yaml:"search_direction"` // both (default) | before | after
	ContextRequired  bool     `yaml:"context_required"`
	ContextMatch     string   `yaml:"context_match"` // whole_word (default) | substring
	NegativeKeywords []string `yaml:"negative_keywords"`
	NegativeDistance int      `yaml:"negative_distance"` // bytes; default 100
	NegativeMatch    string   `yaml:"negative_match"`    // whole_word (default) | substring
}

// SuppressionSpec disqualifies matches by their surroundings (composer SuppressionRule). It
// applies to the rules that name it in suppression_refs and to those whose id or class is in
// applies_to_entity_types; empty applies_to_entity_types means every tokenize/hash rule. A mask
// rule (a secret) is only suppressed when it names the suppression explicitly.
type SuppressionSpec struct {
	ID                   string   `yaml:"id"`
	Description          string   `yaml:"description"`
	AppliesToEntityTypes []string `yaml:"applies_to_entity_types"`
	// Prefix/suffix adjacency: a pattern found in the prefix_distance bytes before the match
	// (default 30) or the suffix_distance bytes after it (default 20). Unanchored; use $ or ^
	// to pin a pattern to the match edge (the window ends/starts there).
	PrefixPatterns []string `yaml:"prefix_patterns"`
	SuffixPatterns []string `yaml:"suffix_patterns"`
	PrefixDistance int      `yaml:"prefix_distance"`
	SuffixDistance int      `yaml:"suffix_distance"`
	// Keywords within keyword_distance bytes (default 60) of either match edge, ASCII case
	// ignored; keyword_match whole_word (default) or substring.
	SuppressKeywords []string `yaml:"suppress_keywords"`
	KeywordDistance  int      `yaml:"keyword_distance"`
	KeywordMatch     string   `yaml:"keyword_match"`
	KnownFPValues    []string `yaml:"known_fp_values"` // exact matched text
	// Structural context: the match lies in a URL after its scheme, or in a file path.
	SuppressInURL      bool `yaml:"suppress_in_url"`
	SuppressInFilePath bool `yaml:"suppress_in_file_path"`
	// SuppressInsidePatterns (extension): the match lies inside a match of one of these regexes,
	// or inside its named group "zone" when it has one, e.g. the account field of an AWS ARN.
	SuppressInsidePatterns []string `yaml:"suppress_inside_patterns"`
	SuppressionAction      string   `yaml:"suppression_action"` // disqualify (the only action)
	// Composer fields with no meaning for telemetry: accepted so composer content parses, but
	// rejected at compile when set.
	SuppressInCodeBlock   bool    `yaml:"suppress_in_code_block"`
	SuppressInEmailHeader bool    `yaml:"suppress_in_email_header"`
	SuppressInHTMLTag     bool    `yaml:"suppress_in_html_tag"`
	ScorePenalty          int     `yaml:"score_penalty"`
	ConfidenceDelta       float64 `yaml:"confidence_delta"`
}

// AllowSpec exempts matched text from redaction: an exact Literal, or a Regex that must match the
// whole matched text.
type AllowSpec struct {
	Literal string `yaml:"literal"`
	Regex   string `yaml:"regex"`
}

// ParseRulePack decodes one YAML rule pack, rejecting unknown fields so a typo cannot silently
// disable a rule.
func ParseRulePack(data []byte) (*RulePack, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p RulePack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse rule pack: %w", err)
	}
	if p.Name == "" || p.Version == "" {
		return nil, fmt.Errorf("rule pack needs name and version")
	}
	return &p, nil
}
