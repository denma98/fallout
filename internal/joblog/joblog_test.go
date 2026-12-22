package joblog

import (
	"strings"
	"testing"
)

const bad = "0e58ed8671d6b60d0890c21b07f8835ace038e67"
const good = "11bd71901bbe5b1630ceea73d27597364c9af683"

func stamp(lines ...string) string {
	return "\ufeff2025-03-14T18:00:00.1234567Z " + strings.Join(lines, "\r\n2025-03-14T18:00:00.1234567Z ") + "\r\n"
}

func TestParse(t *testing.T) {
	l, err := Parse(strings.NewReader(stamp(
		"##[group]GITHUB_TOKEN Permissions", "Contents: read", "IdToken: write", "PullRequests: write", "##[endgroup]",
		"Secret source: Actions",
		"Download action repository 'Tj-Actions/Changed-Files/sub@v45' (SHA:"+strings.ToUpper(bad)+")",
		"Download immutable action package 'actions/checkout@v4'", "Version: 4.2.2", "Source commit SHA: "+good,
		"Download action repository 'old/runner@v1'",
		"Complete job name: build",
		"Contents: write",
		"Download action repository 'nested/late@v1' (SHA:"+good+")")))
	if err != nil {
		t.Fatal(err)
	}
	want := []Download{
		{"tj-actions/changed-files", "Tj-Actions/Changed-Files/sub@v45", "v45", bad, true},
		{"actions/checkout", "actions/checkout@v4", "v4", good, true},
		{"old/runner", "old/runner@v1", "v1", "", true},
		{"nested/late", "nested/late@v1", "v1", good, false},
	}
	if len(l.Downloads) != len(want) {
		t.Fatalf("%+v", l.Downloads)
	}
	for i := range want {
		if l.Downloads[i] != want[i] {
			t.Errorf("got %+v want %+v", l.Downloads[i], want[i])
		}
	}
	if !l.SetupComplete || l.SecretSource != "Actions" || l.Permissions["id-token"] != "write" || l.Permissions["pull-requests"] != "write" || l.Permissions["contents"] != "read" {
		t.Errorf("%+v", l)
	}
}

func TestTruncated(t *testing.T) {
	l, err := Parse(strings.NewReader(stamp("Secret source: None")))
	if err != nil || l.SetupComplete {
		t.Fatalf("a log cut off during setup must not count as complete: %+v %v", l, err)
	}
}
