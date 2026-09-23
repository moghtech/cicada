package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/moghtech/terraform-provider-cicada/internal/client"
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
			name:    "leading byte order mark",
			content: "\uFEFFA=1\nB=2\n",
			want:    []envFileEntry{entry("A", "1", ""), entry("B", "2", "")},
		},
		{
			name:    "byte order mark before a description",
			content: "\uFEFF# described\nA=1\n",
			want:    []envFileEntry{entry("A", "1", "described")},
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
		// Names the server refuses: one `export ` prefix is stripped,
		// a byte order mark only at the start of the file, and a lone
		// CR does not end a line.
		{"export #A=1", "line 1"},
		{"A=1\nexport export A=1", "line 2"},
		{"A=1\n\uFEFFB=2", "line 2"},
		{"A\rB=1", "line 1"},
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

// TestEnvFileReadIsLocalOnly checks that the resource reads the
// environment `local_only`: entries inherited from parent
// environments (or resolved through secret mappings) are not its to
// manage, so a read including them would report them as drift and a
// `delete_unlisted` apply would try to delete them. The fake Core
// refuses a read that is not local_only. `read` is the one place
// GetEnvironmentEnvFile is sent from, for Read and the apply
// read-back alike.
func TestEnvFileReadIsLocalOnly(t *testing.T) {
	ctx := context.Background()
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/read/GetEnvironmentEnvFile" {
			t.Errorf("unexpected request path %s", r.URL.Path)
		}
		body = nil
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["local_only"] != true {
			t.Errorf("env file read is not local_only: %v", body)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "inherited entries requested"})
			return
		}
		_ = json.NewEncoder(w).Encode(client.EnvFile{EnvFile: "# own secret\nA=1\n"})
	}))
	defer srv.Close()

	c, err := client.New(client.Config{Address: srv.URL, ApiKey: "key", ApiSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	r := &environmentEnvFileResource{baseResource{client: c}}
	entries, err := r.read(ctx, "env_1")
	if err != nil {
		t.Fatal(err)
	}
	envs, _ := body["environments"].([]any)
	if len(envs) != 1 || envs[0] != "env_1" {
		t.Errorf("environments not sent as the one environment: %v", body)
	}
	if !equal(entries, []envFileEntry{entry("A", "1", "own secret")}) {
		t.Errorf("entries = %+v", entries)
	}
}

// TestEnvFileDelete checks a destroy deletes exactly the secrets the
// file names: the environment (id or path) resolved through
// GetEnvironment, its secrets listed by id (ListSecrets binds ids
// only), then one BatchDeleteSecrets of the named ones — never a
// secret the file does not list.
func TestEnvFileDelete(t *testing.T) {
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment": respond(client.Environment{Id: "env_1", Name: "prod", Path: "app/prod"}),
		"/read/ListSecrets": respond([]client.Secret{
			{Id: "secret_a", Name: "A", Environment: "env_1"},
			{Id: "secret_b", Name: "B", Environment: "env_1"},
			{Id: "secret_c", Name: "C", Environment: "env_1"},
		}),
		"/write/BatchDeleteSecrets": respond([]client.Secret{}),
	})
	r := &environmentEnvFileResource{baseResource{client: c}}
	s := resourceSchemaOf(t, r)
	state := stateOf(t, s, environmentEnvFileModel{
		Environment:    types.StringValue("app/prod"),
		EnvFile:        types.StringValue("A=1\n# described\nB=2\n"),
		DeleteUnlisted: types.BoolValue(false),
	})
	res := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	if paths := strings.Join(fake.paths(), " "); paths != "/read/GetEnvironment /read/ListSecrets /write/BatchDeleteSecrets" {
		t.Fatalf("requests: %s", paths)
	}
	if env := fake.sent("/read/GetEnvironment")["environment"]; env != "app/prod" {
		t.Errorf("environment lookup: %v", env)
	}
	if envs, _ := fake.sent("/read/ListSecrets")["environments"].([]any); len(envs) != 1 || envs[0] != "env_1" {
		t.Errorf("secrets listed by: %v", fake.sent("/read/ListSecrets"))
	}
	ids, _ := fake.sent("/write/BatchDeleteSecrets")["ids"].([]any)
	if len(ids) != 2 || ids[0] != "secret_a" || ids[1] != "secret_b" {
		t.Errorf("deleted ids: %v", ids)
	}

	// An environment already gone leaves nothing to delete.
	gone, c := newFakeCore(t, map[string]fakeHandler{"/read/GetEnvironment": apiError(http.StatusNotFound, "no environment")})
	r = &environmentEnvFileResource{baseResource{client: c}}
	res = resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() || len(gone.paths()) != 1 {
		t.Errorf("gone environment: %v %v", res.Diagnostics, gone.paths())
	}
}
