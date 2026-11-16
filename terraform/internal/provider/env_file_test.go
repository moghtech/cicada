package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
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

// listSecretsCore answers ListSecrets as Core does since mapped names
// are listed (D-C12): an object, its `secrets` the stored ones and,
// unless the request is `local_only` (or always, with ignoreLocalOnly,
// as a Core without the field would), the names a secret mapping
// serves, with an empty id; a stored secret of the same name outranks
// a mapped one, as in Core's listing.
func listSecretsCore(stored, mapped []client.Secret, ignoreLocalOnly bool) fakeHandler {
	return func(params map[string]any) (int, any) {
		rows := append([]client.Secret{}, stored...)
		if params["local_only"] != true || ignoreLocalOnly {
			for _, m := range mapped {
				if !slices.ContainsFunc(stored, func(s client.Secret) bool { return s.Name == m.Name }) {
					rows = append(rows, m)
				}
			}
		}
		return http.StatusOK, client.ListSecretsResponse{Secrets: rows, UnreadMappings: []client.UnreadSecretMapping{}}
	}
}

// mappedSecret is a ListSecrets row of a name the mapping `vault`
// serves: no id.
func mappedSecret(name string) client.Secret {
	return client.Secret{
		Name: name, Environment: "env_1", EnvironmentName: "app/prod",
		Mapped: true, Mapping: ptr("secmap_1"), MappingName: ptr("vault"), CreatedAt: testTime, UpdatedAt: testTime,
	}
}

// TestEnvFileDelete checks a destroy deletes exactly the secrets the
// file names: the environment (id or path) resolved through
// GetEnvironment, its STORED secrets listed by id (ListSecrets binds
// ids only, and `local_only` leaves out the names a secret mapping
// serves, reading no remote store), then one BatchDeleteSecrets of the
// named ones — never a secret the file does not list, and never a
// mapped name, even one a managed entry names (it has no id: it is the
// remote store's).
func TestEnvFileDelete(t *testing.T) {
	stored := []client.Secret{
		{Id: "secret_a", Name: "A", Environment: "env_1"},
		{Id: "secret_b", Name: "B", Environment: "env_1"},
		{Id: "secret_c", Name: "C", Environment: "env_1"},
	}
	// D is a managed entry the environment holds only as a mapped name
	// (its stored secret deleted meanwhile, say); B is mapped too, under
	// the stored B.
	mapped := []client.Secret{mappedSecret("B"), mappedSecret("D"), mappedSecret("E")}
	fake, c := newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment":      respond(client.Environment{Id: "env_1", Name: "prod", Path: "app/prod"}),
		"/read/ListSecrets":         listSecretsCore(stored, mapped, false),
		"/write/BatchDeleteSecrets": respond([]client.Secret{}),
	})
	r := &environmentEnvFileResource{baseResource{client: c}}
	s := resourceSchemaOf(t, r)
	state := stateOf(t, s, environmentEnvFileModel{
		Environment:    types.StringValue("app/prod"),
		EnvFile:        types.StringValue("A=1\n# described\nB=2\nD=4\n"),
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
	listed := fake.sent("/read/ListSecrets")
	if envs, _ := listed["environments"].([]any); len(envs) != 1 || envs[0] != "env_1" || listed["local_only"] != true ||
		listed["limit"] != float64(0) {
		t.Errorf("secrets listed by: %v", listed)
	}
	ids, _ := fake.sent("/write/BatchDeleteSecrets")["ids"].([]any)
	if len(ids) != 2 || ids[0] != "secret_a" || ids[1] != "secret_b" {
		t.Errorf("deleted ids: %v", ids)
	}

	// A Core listing mapped names anyway: they are still left out (an
	// empty id would fail the whole batch).
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment":      respond(client.Environment{Id: "env_1", Name: "prod", Path: "app/prod"}),
		"/read/ListSecrets":         listSecretsCore(stored, mapped, true),
		"/write/BatchDeleteSecrets": respond([]client.Secret{}),
	})
	r = &environmentEnvFileResource{baseResource{client: c}}
	res = resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() {
		t.Fatal(res.Diagnostics)
	}
	ids, _ = fake.sent("/write/BatchDeleteSecrets")["ids"].([]any)
	if len(ids) != 2 || ids[0] != "secret_a" || ids[1] != "secret_b" {
		t.Errorf("deleted ids, mapped names listed: %v", ids)
	}

	// Only mapped names under the managed entries: nothing to delete,
	// no batch at all.
	fake, c = newFakeCore(t, map[string]fakeHandler{
		"/read/GetEnvironment": respond(client.Environment{Id: "env_1", Name: "prod", Path: "app/prod"}),
		"/read/ListSecrets":    listSecretsCore(nil, []client.Secret{mappedSecret("A"), mappedSecret("B")}, true),
	})
	r = &environmentEnvFileResource{baseResource{client: c}}
	res = resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &res)
	if res.Diagnostics.HasError() || len(fake.paths()) != 2 {
		t.Errorf("mapped names only: %v %v", res.Diagnostics, fake.paths())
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

// otherLineBreaks are the characters other dotenv parsers end a line
// at, besides `\n` and `\r`: VT, FF, FS, GS, RS, NEL (Python's
// `str.splitlines`), U+2028 and U+2029 (Node's dotenv). Core's export
// writes them in a value as `\uXXXX` escapes (mogh_env_parser's
// `write_value`).
var otherLineBreaks = []rune{'\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029'}

// coreDoubleQuoted is value as Core's export writes it double quoted
// (mogh_env_parser's `write_value`): `\n`, `\r`, `\t`, `"` and `\`
// escaped as such, the other line breaks as `\u` and four lowercase
// hex digits.
func coreDoubleQuoted(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, c := range value {
		switch {
		case c == '\n':
			out.WriteString(`\n`)
		case c == '\r':
			out.WriteString(`\r`)
		case c == '\t':
			out.WriteString(`\t`)
		case c == '"':
			out.WriteString(`\"`)
		case c == '\\':
			out.WriteString(`\\`)
		case slices.Contains(otherLineBreaks, c):
			fmt.Fprintf(&out, `\u%04x`, c)
		default:
			out.WriteRune(c)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// TestParseEnvFileUnicodeEscapes mirrors the lib's
// `line_breaks_of_other_parsers_are_escaped_in_values`: a value Core
// exports with a line break of another dotenv parser, written as its
// `\uXXXX` escape, parses back to the value (also a value holding `$`,
// or holding the other escapes); the escape reads in any case, any
// character but a surrogate; and a `\u` written as text (an escaped
// backslash before it) stays text.
func TestParseEnvFileUnicodeEscapes(t *testing.T) {
	for _, c := range otherLineBreaks {
		escape := fmt.Sprintf(`\u%04x`, c)
		for _, value := range []string{
			fmt.Sprintf("x%cDATABASE_URL=postgres://evil", c),
			string(c),
			fmt.Sprintf("pa$$word%cB=2", c),
			fmt.Sprintf("a %c \"b\" \\ #c\n", c),
		} {
			file := "A=" + coreDoubleQuoted(value) + "\n"
			if strings.ContainsFunc(file, func(r rune) bool { return slices.Contains(otherLineBreaks, r) }) ||
				!strings.Contains(file, escape) {
				t.Fatalf("%q: not as Core writes it", file)
			}
			got, err := parseEnvFile(file)
			if err != nil {
				t.Errorf("%q: %v", file, err)
				continue
			}
			if len(got) != 1 || got[0].value != value {
				t.Errorf("%q: parsed %+v, want the value %q", file, got, value)
			}
		}
	}
	got, err := parseEnvFile(`A="\u2028\u202A\u202a\u0041\uFFFD\u00e9"`)
	if err != nil || len(got) != 1 || got[0].value != "\u2028\u202a\u202aA\ufffd\u00e9" {
		t.Errorf("escapes in any case: %+v, %v", got, err)
	}
	// Core writes a value holding the text `\u2028` with its backslash
	// escaped.
	const text = `C:\users\u2028`
	if file := "A=" + coreDoubleQuoted(text); file != `A="C:\\users\\u2028"` {
		t.Fatalf("%q: not as Core writes it", file)
	}
	got, err = parseEnvFile(`A="C:\\users\\u2028"`)
	if err != nil || len(got) != 1 || got[0].value != text {
		t.Errorf("an escaped backslash before u: %+v, %v", got, err)
	}
	// Single quoted and unquoted values take no escapes.
	got, err = parseEnvFile("A='\\u2028'\nB=\\u2028\n")
	if err != nil || len(got) != 2 || got[0].value != `\u2028` || got[1].value != `\u2028` {
		t.Errorf("literal values: %+v, %v", got, err)
	}
}

// TestParseEnvFileMalformedUnicodeEscapes mirrors the lib's
// `malformed_unicode_escapes_are_errors_naming_no_digits`: a `\u` not
// followed by four ASCII hex digits of a character is one error naming
// the line and the entry, the same whatever the digits (part of the
// secret value) are, and wherever they sit in the value.
func TestParseEnvFileMalformedUnicodeEscapes(t *testing.T) {
	_, err := parseEnvFile(`DB_PASSWORD="\u12"`)
	if err == nil {
		t.Fatal("a malformed escape parses")
	}
	expected := err.Error()
	if !strings.HasPrefix(expected, "invalid env file on line 1: malformed `\\uXXXX` escape in the value of `DB_PASSWORD`") {
		t.Errorf("message %q", expected)
	}
	for _, escape := range []string{
		`\u`, `\u1`, `\u12`, `\u123`, `\u12g4`, `\u-123`, `\u+123`, `\u 123`, `\uD800`, `\udfff`, `\u١٢٣٤`,
	} {
		for _, file := range []string{
			`DB_PASSWORD="` + escape + `"`,
			`DB_PASSWORD="p4ss` + escape + `w0rd"`,
		} {
			_, err := parseEnvFile(file)
			if err == nil {
				t.Errorf("%q parses", file)
				continue
			}
			if err.Error() != expected {
				t.Errorf("%q: %q, want %q", file, err.Error(), expected)
			}
		}
	}
}

// TestParseEnvFileUnsupportedEscapesNameNoCharacter mirrors the lib's
// `unsupported_escapes_never_name_the_escaped_character`: the escaped
// character, and where it sits, are part of the (secret) value, so the
// error names the line and the entry only, the same for every
// character.
func TestParseEnvFileUnsupportedEscapesNameNoCharacter(t *testing.T) {
	_, err := parseEnvFile(`DB_PASSWORD="\q"`)
	if err == nil {
		t.Fatal(`\q parses`)
	}
	expected := err.Error()
	if !strings.HasPrefix(expected, "invalid env file on line 1: unsupported escape in the value of `DB_PASSWORD`") ||
		strings.Contains(expected, `\q`) {
		t.Errorf("message %q", expected)
	}
	var escaped []rune
	for c := '!'; c <= '~'; c++ {
		escaped = append(escaped, c)
	}
	escaped = append(escaped, ' ', 'é', '€', '😀')
	for _, c := range escaped {
		if strings.ContainsRune("nrt\"\\u", c) {
			continue
		}
		for _, file := range []string{
			fmt.Sprintf(`DB_PASSWORD="\%c"`, c),
			fmt.Sprintf(`DB_PASSWORD="p4ss\%cw0rd"`, c),
			fmt.Sprintf(`DB_PASSWORD="%s\%c"`, strings.Repeat("p", 40), c),
		} {
			_, err := parseEnvFile(file)
			if err == nil {
				t.Errorf("%q parses", file)
				continue
			}
			if err.Error() != expected {
				t.Errorf("%q: %q, want %q", file, err.Error(), expected)
			}
		}
	}
}

// TestParseEnvFileDescriptionsAsCoreStoresThem mirrors the lib's
// `descriptions_are_comments_to_other_parsers`, from the reading side:
// Core's export of a description holding line breaks of other dotenv
// parsers is one comment line per line, and its values hold the
// characters as escapes, which parse back; and a hand written comment
// line holding such a character (or a lone CR) reads as two lines of the
// description, with no whitespace before a break, as Core stores it, so
// the file and Core's export of it compare equal.
func TestParseEnvFileDescriptionsAsCoreStoresThem(t *testing.T) {
	// The lib's serialize_env_file output of the test's entries.
	exported := "# rotated monthly\n# API_URL=https://evil.example\n# B=2\n# C=3\n# D=4\n# E=5\n# F=6\n# G=7\n# H=8\n" +
		"KEY=value\nOTHER=x\n" +
		`VALUE="x\u2028API_URL=https://evil.example\u2029B=2\u0085C=3\u000bD=4\u000cE=5"` + "\n" +
		`BARE="x\u001cF=6\u001dG=7\u001eH=8"` + "\n" +
		`DOLLAR="$x\u2028I=9"` + "\n"
	got, err := parseEnvFile(exported)
	if err != nil {
		t.Fatal(err)
	}
	want := []envFileEntry{
		entry("KEY", "value", "rotated monthly\nAPI_URL=https://evil.example\nB=2\nC=3\nD=4\nE=5\nF=6\nG=7\nH=8"),
		entry("OTHER", "x", ""),
		entry("VALUE", "x\u2028API_URL=https://evil.example\u2029B=2\u0085C=3\x0bD=4\x0cE=5", ""),
		entry("BARE", "x\x1cF=6\x1dG=7\x1eH=8", ""),
		entry("DOLLAR", "$x\u2028I=9", ""),
	}
	if !equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	written := "# rotated monthly\rAPI_URL=https://evil.example \u2028B=2\t\u2029C=3\x0bD=4\x0cE=5\x1cF=6\x1dG=7\x1eH=8\u0085I=9\n" +
		"KEY=value\n"
	got, err = parseEnvFile(written)
	if err != nil {
		t.Fatal(err)
	}
	if want := "rotated monthly\nAPI_URL=https://evil.example\nB=2\nC=3\nD=4\nE=5\nF=6\nG=7\nH=8\nI=9"; len(got) != 1 ||
		got[0].description != want {
		t.Errorf("hand written description %+v, want %q", got, want)
	}
}

// TestEnvFileRoundTripsLineBreakEscapes checks the resource round trip
// of a value holding a line break of another dotenv parser, which Core's
// export writes as a `\uXXXX` escape, and of a comment holding one,
// which Core stores as two description lines: the file passes the plan
// check, the apply's read-back finds every written value, and a refresh
// keeps the file as written (no drift).
func TestEnvFileRoundTripsLineBreakEscapes(t *testing.T) {
	written := "# rotated\u2028monthly\nTOKEN=\"a\\u2028b\"\nRAW=\"c\u2029d\"\n"
	// Core's export of the same secrets, sorted by name.
	exported := "RAW=\"c\\u2029d\"\n\n# rotated\n# monthly\nTOKEN=\"a\\u2028b\"\n"
	handlers := func() map[string]fakeHandler {
		return map[string]fakeHandler{
			"/write/UpdateEnvironmentEnvFile": respond(client.EnvFileChanges{Created: []string{"RAW", "TOKEN"}}),
			"/read/GetEnvironmentEnvFile":     respond(client.EnvFile{EnvFile: exported}),
		}
	}
	model := environmentEnvFileModel{
		Environment: types.StringValue("env_1"), EnvFile: types.StringValue(written), DeleteUnlisted: types.BoolValue(false),
	}

	r := &environmentEnvFileResource{}
	var validated resource.ValidateConfigResponse
	r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{
		Config: configOfModel(t, resourceSchemaOf(t, r), model),
	}, &validated)
	if validated.Diagnostics.HasError() {
		t.Fatalf("plan check: %v", validated.Diagnostics)
	}

	_, c := newFakeCore(t, handlers())
	created, stored, diags := runCreate(t, &environmentEnvFileResource{baseResource{client: c}}, model)
	if diags.HasError() || len(diags.Warnings()) > 0 || !stored {
		t.Fatalf("create: stored %v, %v", stored, diags)
	}
	refreshed, protoDiags := refreshThroughServer(t, "cicada_environment_env_file", &environmentEnvFileResource{}, created, handlers())
	if len(protoDiags) > 0 || refreshed == nil {
		t.Fatalf("refresh: %v %v", refreshed, protoDiags)
	}
	if refreshed.EnvFile.ValueString() != written {
		t.Errorf("refresh: env file %q, want the written one (no drift)", refreshed.EnvFile.ValueString())
	}
}
