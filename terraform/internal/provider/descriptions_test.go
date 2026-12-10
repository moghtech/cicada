package provider

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// docsBase is where the descriptions send the reader for the details.
const docsBase = "https://docs.mogh.tech/cicada/docs/"

// TestDescriptions checks the form of the schema descriptions, from
// which the registry docs are generated. The descriptions are short,
// and the docs site holds the details. Every schema and every
// attribute has a description. Each resource and each data source
// links to the docs site. Each link goes to the docs site or to
// mogh.tech. The text says Cicada, never Core.
func TestDescriptions(t *testing.T) {
	ctx := context.Background()
	server := providerserver.NewProtocol6(New("test")())()
	schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`\]\(([^)]*)\)`)
	core := regexp.MustCompile(`\bCore\b`)
	described := func(at, description string) {
		if strings.TrimSpace(description) == "" {
			t.Errorf("%s: no description", at)
		}
		for _, m := range link.FindAllStringSubmatch(description, -1) {
			if !strings.HasPrefix(m[1], docsBase) && !strings.HasPrefix(m[1], "https://mogh.tech/") {
				t.Errorf("%s: a link goes outside the docs: %s", at, m[1])
			}
		}
		if core.MatchString(description) {
			t.Errorf("%s: the description says Core, not Cicada: %s", at, description)
		}
	}
	var walk func(at string, attributes []*tfprotov6.SchemaAttribute)
	walk = func(at string, attributes []*tfprotov6.SchemaAttribute) {
		for _, a := range attributes {
			described(at+"."+a.Name, a.Description)
			if a.NestedType != nil {
				walk(at+"."+a.Name, a.NestedType.Attributes)
			}
		}
	}
	schemaOf := func(at string, s *tfprotov6.Schema) {
		described(at, s.Block.Description)
		if !strings.Contains(s.Block.Description, "]("+docsBase) {
			t.Errorf("%s: the description does not link to the docs: %s", at, s.Block.Description)
		}
		walk(at, s.Block.Attributes)
	}
	schemaOf("provider", schemas.Provider)
	for name, s := range schemas.ResourceSchemas {
		schemaOf(name, s)
	}
	for name, s := range schemas.DataSourceSchemas {
		schemaOf("data."+name, s)
	}
}
