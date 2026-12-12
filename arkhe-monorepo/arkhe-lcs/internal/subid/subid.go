// Package subid validates and normalizes 3GPP subscriber identifiers (IMSI,
// SUPI, and SUCI) before they are interpolated into outbound UDM SBI URLs.
package subid

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrInvalidSubscriberID indicates that a subscriber identifier does not
// conform to strict 3GPP syntax or contains unsafe URL characters.
var ErrInvalidSubscriberID = errors.New("invalid subscriber identifier")

const maxIdentifierLen = 255

var (
	naiUserRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	naiRealmRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$`)
	suciRe     = regexp.MustCompile(`^suci-[A-Za-z0-9._-]+$`)
)

func hasUnsafeURLChars(s string) bool {
	if s == "" || len(s) > maxIdentifierLen {
		return true
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\?#%") {
		return true
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		// Reject whitespace and non-printable ASCII / non-ASCII bytes.
		if b <= 0x20 || b >= 0x7f {
			return true
		}
	}
	return false
}

// ValidateIMSI checks that imsi consists strictly of 5 to 15 ASCII digits.
func ValidateIMSI(imsi string) error {
	if len(imsi) < 5 || len(imsi) > 15 {
		return fmt.Errorf("%w: imsi must be 5 to 15 ASCII digits", ErrInvalidSubscriberID)
	}
	for i := 0; i < len(imsi); i++ {
		if imsi[i] < '0' || imsi[i] > '9' {
			return fmt.Errorf("%w: imsi must contain only ASCII digits", ErrInvalidSubscriberID)
		}
	}
	return nil
}

// NormalizeIMSI validates an IMSI (accepting either "<5..15 digits>" or
// "imsi-<5..15 digits>") and returns the bare numeric IMSI.
func NormalizeIMSI(raw string) (string, error) {
	if hasUnsafeURLChars(raw) {
		return "", fmt.Errorf("%w: unsafe characters in imsi", ErrInvalidSubscriberID)
	}
	trimmed := strings.TrimPrefix(raw, "imsi-")
	if err := ValidateIMSI(trimmed); err != nil {
		return "", err
	}
	return trimmed, nil
}

// NormalizeSUPI validates a 3GPP SUPI and returns its canonical form:
//   - bare 5..15 ASCII digits -> "imsi-<digits>"
//   - "imsi-<5..15 digits>"   -> "imsi-<digits>"
//   - "nai-<user>@<realm>"    -> "nai-<user>@<realm>"
//
// Any identifier containing "/", "\\", "?", "#", "%", "..", whitespace, or
// invalid syntax is rejected.
func NormalizeSUPI(raw string) (string, error) {
	if hasUnsafeURLChars(raw) {
		return "", fmt.Errorf("%w: unsafe characters in supi", ErrInvalidSubscriberID)
	}
	if strings.HasPrefix(raw, "imsi-") {
		digits := strings.TrimPrefix(raw, "imsi-")
		if err := ValidateIMSI(digits); err != nil {
			return "", err
		}
		return raw, nil
	}
	if strings.HasPrefix(raw, "nai-") {
		nai := strings.TrimPrefix(raw, "nai-")
		if err := validateNAI(nai); err != nil {
			return "", err
		}
		return raw, nil
	}
	if err := ValidateIMSI(raw); err != nil {
		return "", err
	}
	return "imsi-" + raw, nil
}

func validateNAI(nai string) error {
	user, realm, ok := strings.Cut(nai, "@")
	if !ok || user == "" || realm == "" || strings.Contains(realm, "@") {
		return fmt.Errorf("%w: invalid NAI format", ErrInvalidSubscriberID)
	}
	if strings.HasPrefix(user, ".") || strings.HasSuffix(user, ".") {
		return fmt.Errorf("%w: invalid NAI username", ErrInvalidSubscriberID)
	}
	if !naiUserRe.MatchString(user) || !naiRealmRe.MatchString(realm) {
		return fmt.Errorf("%w: invalid NAI syntax", ErrInvalidSubscriberID)
	}
	return nil
}

// ValidateSUCI checks that suci is a safe "suci-" prefixed 3GPP SUCI without
// path traversal, query, fragment, percent-encoding, or whitespace characters.
func ValidateSUCI(suci string) error {
	if hasUnsafeURLChars(suci) || !suciRe.MatchString(suci) {
		return fmt.Errorf("%w: invalid suci", ErrInvalidSubscriberID)
	}
	return nil
}
