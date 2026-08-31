package provider

import (
	"strings"
	"testing"
)

func entry(name, value, description string) envFileEntry {
	return envFileEntry{name: name, value: value, description: description}
}

// equal compares everything but the raw text, which only matters for
// re-rendering.
func equal(got []envFileEntry, want []envFileEntry) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].name != want[i].name || got[i].value != want[i].value ||
			got[i].description != want[i].description {
			return false
		}
	}
	return true
}

// TestParseEnvFile mirrors the server's parser tests
// (bin/core/src/env_file.rs): the two implementations have to agree
// on what a file means, or Read reports drift on identical secrets.
func TestParseEnvFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    []envFileEntry
	}{
		{
			name:    "comments are descriptions",
			content: "KEY=value\n\n# Comments are one to one with\n# the secret below's description\nI_HAVE=\"a description\"\n",
			want: []envFileEntry{
				entry("KEY", "value", ""),
				entry("I_HAVE", "a description", "Comments are one to one with\nthe secret below's description"),
			},
		},
		{
			name:    "blank line detaches comments",
			content: "# floating comment\n\nKEY=1\n",
			want:    []envFileEntry{entry("KEY", "1", "")},
		},
		{
			name:    "quoting and export",
			content: "A='literal \\n kept'\nB=\"escaped\\nnewline\"\nexport C= spaced out \nD=\n",
			want: []envFileEntry{
				entry("A", "literal \\n kept", ""),
				entry("B", "escaped\nnewline", ""),
				entry("C", "spaced out", ""),
				entry("D", "", ""),
			},
		},
		{
			name:    "no trailing newline",
			content: "A=1",
			want:    []envFileEntry{entry("A", "1", "")},
		},
		{
			name:    "empty file",
			content: "",
			want:    nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEnvFile(tc.content)
			if err != nil {
				t.Fatal(err)
			}
			if !equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseEnvFileRejectsMalformed(t *testing.T) {
	for _, tc := range []struct{ content, message string }{
		{"KEY", "line 1"},
		{"=value", "line 1"},
		{"A=1\nA=2", "line 2"},
		{"A=\"unterminated", "line 1"},
		{"A='unterminated", "line 1"},
		{"A=\"closed\" extra", "line 1"},
		{"A=\"bad \\x escape\"", "line 1"},
	} {
		_, err := parseEnvFile(tc.content)
		if err == nil {
			t.Errorf("%q should not parse", tc.content)
			continue
		}
		if !strings.Contains(err.Error(), tc.message) {
			t.Errorf("%q: %v missing %q", tc.content, err, tc.message)
		}
	}
}

// TestRenderEnvFile checks that re-emitting parsed entries — what
// Read does when it surfaces a subset of the environment — matches
// the server's own serialization of the same entries.
func TestRenderEnvFile(t *testing.T) {
	// The server's rendering of five secrets, two described.
	const rendered = "ALPHA=alpha-value\n" +
		"\n" +
		"# a described secret\n" +
		"BRAVO=\"bravo value\"\n" +
		"CHARLIE=charlie\n" +
		"\n" +
		"# multi\n" +
		"# line\n" +
		"#\n" +
		"# desc\n" +
		"DELTA=delta\n" +
		"ECHO=echo\n"

	entries, err := parseEnvFile(rendered)
	if err != nil {
		t.Fatal(err)
	}
	if got := renderEnvFile(entries); got != rendered {
		t.Errorf("round trip changed the file:\n%q\nwant\n%q", got, rendered)
	}
	if entries[3].description != "multi\nline\n\ndesc" {
		t.Errorf("description = %q", entries[3].description)
	}

	// A subset renders as the server would render just those secrets:
	// the leading blank line before a described entry is dropped when
	// it ends up first.
	subset := []envFileEntry{entries[1], entries[4]}
	want := "# a described secret\nBRAVO=\"bravo value\"\nECHO=echo\n"
	if got := renderEnvFile(subset); got != want {
		t.Errorf("subset = %q, want %q", got, want)
	}
}

// TestEnvFileMissed covers the check apply() makes after writing:
// the environment must really hold what was just written.
func TestEnvFileMissed(t *testing.T) {
	written, err := parseEnvFile("ALPHA=a\nBRAVO=b\nCHARLIE=c\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		remote string
		want   []string
	}{
		{"all written", "ALPHA=a\nBRAVO=b\nCHARLIE=c\n", nil},
		{"unlisted secrets are not ours", "ALPHA=a\nBRAVO=b\nCHARLIE=c\nOTHER=x\n", []string{}},
		{"deleted underneath the write", "ALPHA=a\nCHARLIE=c\n", []string{"BRAVO"}},
		{"overwritten underneath the write", "ALPHA=a\nBRAVO=other\nCHARLIE=c\n", []string{"BRAVO"}},
		{"environment emptied", "", []string{"ALPHA", "BRAVO", "CHARLIE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote, err := parseEnvFile(tc.remote)
			if err != nil {
				t.Fatal(err)
			}
			got := envFileMissed(written, remote)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
