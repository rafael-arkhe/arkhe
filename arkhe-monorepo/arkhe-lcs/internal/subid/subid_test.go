package subid

import (
	"errors"
	"testing"
)

func TestValidateIMSI(t *testing.T) {
	valid := []string{
		"00101",
		"001010000000001",
		"310150123456789",
	}
	for _, v := range valid {
		if err := ValidateIMSI(v); err != nil {
			t.Errorf("ValidateIMSI(%q) unexpected error: %v", v, err)
		}
	}

	invalid := []string{
		"",
		"1234",
		"1234567890123456",
		"imsi-001010000000001",
		"00101000000000a",
		"001010000000001/..",
		"001010000000001?probe=1",
		"001010000000001#frag",
		" 001010000000001",
		"001010000000001\n",
	}
	for _, v := range invalid {
		if err := ValidateIMSI(v); !errors.Is(err, ErrInvalidSubscriberID) {
			t.Errorf("ValidateIMSI(%q) expected ErrInvalidSubscriberID, got %v", v, err)
		}
	}
}

func TestNormalizeIMSI(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"001010000000001", "001010000000001"},
		{"imsi-001010000000001", "001010000000001"},
		{"12345", "12345"},
		{"imsi-12345", "12345"},
	}
	for _, tc := range cases {
		got, err := NormalizeIMSI(tc.in)
		if err != nil {
			t.Errorf("NormalizeIMSI(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeIMSI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"imsi-",
		"imsi-imsi-001010000000001",
		"001010000000001/../../../internal/marker-am?probe=1#",
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001%2f..",
		"001010000000001\\admin",
		"nai-user@example.com",
		"001010000000001 ",
	}
	for _, v := range invalid {
		if _, err := NormalizeIMSI(v); !errors.Is(err, ErrInvalidSubscriberID) {
			t.Errorf("NormalizeIMSI(%q) expected ErrInvalidSubscriberID, got %v", v, err)
		}
	}
}

func TestNormalizeSUPI(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"001010000000001", "imsi-001010000000001"},
		{"imsi-001010000000001", "imsi-001010000000001"},
		{"nai-user@example.com", "nai-user@example.com"},
		{"nai-ue.1_a+b-c@3gppnetwork.org", "nai-ue.1_a+b-c@3gppnetwork.org"},
	}
	for _, tc := range cases {
		got, err := NormalizeSUPI(tc.in)
		if err != nil {
			t.Errorf("NormalizeSUPI(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeSUPI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"imsi-1234",
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001/../../../internal/marker-am?probe=1#",
		"nai-user/../../admin@example.com",
		"nai-user@example.com?probe=1",
		"nai-user@example.com#frag",
		"nai-user..name@example.com",
		"nai-user@example..com",
		"nai-user%2f@example.com",
		"nai-user\\@example.com",
		"nai-user @example.com",
		"nai-missingrealm@",
		"nai-@example.com",
		"nai-a@b@c.com",
		"suci-0-310-150-0-0-1234567890",
	}
	for _, v := range invalid {
		if _, err := NormalizeSUPI(v); !errors.Is(err, ErrInvalidSubscriberID) {
			t.Errorf("NormalizeSUPI(%q) expected ErrInvalidSubscriberID, got %v", v, err)
		}
	}
}

func TestValidateSUCI(t *testing.T) {
	if err := ValidateSUCI("suci-0-310-150-0-0-1234567890"); err != nil {
		t.Errorf("ValidateSUCI valid failed: %v", err)
	}
	invalid := []string{
		"",
		"suci-",
		"imsi-001010000000001",
		"suci-0-310-150/../../../evil?probe=1#",
		"suci-0-310-150..evil",
		"suci-0-310-150%2fevil",
		"suci-0-310-150 evil",
	}
	for _, v := range invalid {
		if err := ValidateSUCI(v); !errors.Is(err, ErrInvalidSubscriberID) {
			t.Errorf("ValidateSUCI(%q) expected ErrInvalidSubscriberID, got %v", v, err)
		}
	}
}
