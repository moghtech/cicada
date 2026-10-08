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
			// The server single quotes a value containing `$` when it
			// holds no `'` or line break, and double quotes the others.
			name:    "dollar values as the server quotes them",
			content: "A='pa$$word'\nB='${HOME}/x y'\nC='a\\$b'\nD=\"it's $5\"\nE=\"$a\\nb\"\n",
			want: []envFileEntry{
				entry("A", "pa$$word", ""),
				entry("B", "${HOME}/x y", ""),
				entry("C", "a\\$b", ""),
				entry("D", "it's $5", ""),
				entry("E", "$a\nb", ""),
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
		"CHARLIE='charlie$1'\n" +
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

// TestEnvFileRoundTripsDollarValues checks the resource round trip of
// values holding `$`, which Core's export single quotes (no `'` or line
// break in them) or double quotes (the others): the apply's read-back
// finds every written value, and a refresh keeps the file as written
// (no drift), while a value changed outside Terraform still surfaces as
// Core's rendering of it.
func TestEnvFileRoundTripsDollarValues(t *testing.T) {
	written := "# database\nDB_PASSWORD=pa$$word\nTEMPLATE=\"${HOME}/x y\"\nPRICE='$5'\nQUOTE=\"it's $5\"\nPLAIN=plain\n"
	// Core's export of the same secrets (bin/core/src/env_file.rs
	// write_value), sorted by name.
	exported := "# database\nDB_PASSWORD='pa$$word'\nPLAIN=plain\nPRICE='$5'\nQUOTE=\"it's $5\"\nTEMPLATE='${HOME}/x y'\n"
	handlers := func(export string) map[string]fakeHandler {
		return map[string]fakeHandler{
			"/write/UpdateEnvironmentEnvFile": respond(client.EnvFileChanges{
				Created: []string{"DB_PASSWORD", "PLAIN", "PRICE", "QUOTE", "TEMPLATE"},
			}),
			"/read/GetEnvironmentEnvFile": respond(client.EnvFile{EnvFile: export}),
		}
	}
	model := environmentEnvFileModel{
		Environment: types.StringValue("env_1"), EnvFile: types.StringValue(written), DeleteUnlisted: types.BoolValue(false),
	}

	// The apply: written, then read back without a "did not stick".
	fake, c := newFakeCore(t, handlers(exported))
	created, stored, diags := runCreate(t, &environmentEnvFileResource{baseResource{client: c}}, model)
	if diags.HasError() || len(diags.Warnings()) > 0 || !stored {
		t.Fatalf("create: stored %v, %v", stored, diags)
	}
	if sent := fake.sent("/write/UpdateEnvironmentEnvFile")["env_file"]; sent != written {
		t.Errorf("sent env file %q, want the configured one", sent)
	}

	// A refresh keeps the configured text: the values match.
	refreshed, protoDiags := refreshThroughServer(t, "cicada_environment_env_file", &environmentEnvFileResource{}, created, handlers(exported))
	if len(protoDiags) > 0 || refreshed == nil {
		t.Fatalf("refresh: %v %v", refreshed, protoDiags)
	}
	if refreshed.EnvFile.ValueString() != written {
		t.Errorf("refresh: env file %q, want the written one (no drift)", refreshed.EnvFile.ValueString())
	}

	// A value changed outside Terraform surfaces as Core renders it.
	drifted := strings.Replace(exported, "DB_PASSWORD='pa$$word'", "DB_PASSWORD='pa$$word2'", 1)
	refreshed, protoDiags = refreshThroughServer(t, "cicada_environment_env_file", &environmentEnvFileResource{}, created, handlers(drifted))
	if len(protoDiags) > 0 || refreshed == nil {
		t.Fatalf("drift refresh: %v %v", refreshed, protoDiags)
	}
	entries, err := parseEnvFile(refreshed.EnvFile.ValueString())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(refreshed.EnvFile.ValueString(), "DB_PASSWORD='pa$$word2'\n") ||
		envFileByName(entries)["DB_PASSWORD"].value != "pa$$word2" || envFileByName(entries)["TEMPLATE"].value != "${HOME}/x y" {
		t.Errorf("drift refresh: env file %q", refreshed.EnvFile.ValueString())
	}
}
