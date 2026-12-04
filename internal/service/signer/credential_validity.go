package signer

import (
	"errors"
	"time"
)

// credentialValidity preserves caller-requested dates rather than silently
// replacing every credential with a one-year lifetime.
func credentialValidity(issued, expires *string, now time.Time) (time.Time, time.Time, error) {
	start := now.UTC()
	if issued != nil {
		parsed, err := time.Parse(time.RFC3339Nano, *issued)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("invalid issuanceDate")
		}
		start = parsed.UTC()
	}
	end := start.AddDate(1, 0, 0)
	if expires != nil {
		parsed, err := time.Parse(time.RFC3339Nano, *expires)
		if err != nil {
			return time.Time{}, time.Time{}, errors.New("invalid expirationDate")
		}
		end = parsed.UTC()
	}
	if !end.After(start) || !end.After(now) {
		return time.Time{}, time.Time{}, errors.New("expirationDate must follow issuanceDate and current time")
	}
	return start, end, nil
}
