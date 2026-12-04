package signer

import (
	"testing"
	"time"
)

func TestCredentialValidityPreservesRequestedWindow(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	from, until := "2026-12-03T11:00:00+01:00", "2027-01-01T10:00:00Z"
	start, end, err := credentialValidity(&from, &until, now)
	if err != nil || start.Format(time.RFC3339) != "2026-12-03T10:00:00Z" || end.Format(time.RFC3339) != until {
		t.Fatalf("window not preserved: %v", err)
	}
	_, defaultEnd, err := credentialValidity(nil, nil, now)
	if err != nil || !defaultEnd.Equal(now.AddDate(1, 0, 0)) {
		t.Fatal("default lifetime changed")
	}
	for _, value := range []string{"2026-12-03T10:00:00Z", "2026-12-04T00:00:00Z", "2027-02-30T00:00:00Z", "invalid"} {
		if _, _, err := credentialValidity(nil, &value, now); err == nil {
			t.Fatalf("accepted invalid end: %s", value)
		}
	}
}
