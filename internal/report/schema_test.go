package report_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/report"
)

func TestSchemaMatchesStructs(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../docs/schema/report.v1.json") //nolint:gosec // G304 schema path is fixed
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(body, &schema); err != nil {
		t.Fatal(err)
	}
	defs, ok := schema["$defs"].(map[string]any)
	if !ok {
		t.Fatal("schema has no $defs")
	}
	checks := map[string]reflect.Type{
		"Document":     reflect.TypeOf(report.Document{}),
		"Tool":         reflect.TypeOf(report.Tool{}),
		"Target":       reflect.TypeOf(report.Target{}),
		"Host":         reflect.TypeOf(report.Host{}),
		"Options":      reflect.TypeOf(report.OutputOptions{}),
		"Phase":        reflect.TypeOf(report.Phase{}),
		"Diagnosis":    reflect.TypeOf(report.Diagnosis{}),
		"Finding":      reflect.TypeOf(report.Finding{}),
		"DNSDetails":   reflect.TypeOf(report.DNSDetails{}),
		"DNSAddresses": reflect.TypeOf(report.DNSAddresses{}),
		"DNSAddress":   reflect.TypeOf(report.DNSAddress{}),
		"DNSQuery":     reflect.TypeOf(report.DNSQuery{}),
		"TCPDetails":   reflect.TypeOf(report.TCPDetails{}),
		"TCPAttempt":   reflect.TypeOf(report.TCPAttempt{}),
		"TLSDetails":   reflect.TypeOf(report.TLSDetails{}),
		"TLSAddress":   reflect.TypeOf(report.TLSAddress{}),
		"TLSCert":      reflect.TypeOf(report.TLSCert{}),
		"HTTPDetails":  reflect.TypeOf(report.HTTPDetails{}),
		"HTTPHop":      reflect.TypeOf(report.HTTPHop{}),
		"HTTPHeader":   reflect.TypeOf(report.HTTPHeader{}),
		"HTTPDate":     reflect.TypeOf(report.HTTPDate{}),
	}
	if len(defs) != len(checks) {
		t.Fatalf("schema defs %d, struct checks %d", len(defs), len(checks))
	}
	for name, typ := range checks {
		raw, ok := defs[name]
		if !ok {
			t.Errorf("schema missing %s", name)
			continue
		}
		def, ok := raw.(map[string]any)
		if !ok {
			t.Errorf("%s is not an object", name)
			continue
		}
		props, ok := def["properties"].(map[string]any)
		if !ok {
			t.Errorf("%s has no properties", name)
			continue
		}
		got := map[string]struct{}{}
		for key := range props {
			got[key] = struct{}{}
		}
		want := jsonTagNames(t, typ)
		if len(got) != len(want) {
			t.Errorf("%s properties %v, struct tags %v", name, keys(got), keys(want))
			continue
		}
		for key := range want {
			if _, ok := got[key]; !ok {
				t.Errorf("%s struct tag %s missing from schema", name, key)
			}
		}
	}
	assertNoMap(t, reflect.TypeOf(report.Document{}), map[reflect.Type]bool{})
	for _, typ := range checks {
		assertNoMap(t, typ, map[reflect.Type]bool{})
	}
}

func jsonTagNames(t *testing.T, typ reflect.Type) map[string]struct{} {
	t.Helper()
	names := map[string]struct{}{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.PkgPath != "" {
			continue
		}
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			t.Fatalf("%s.%s has no json name", typ.Name(), field.Name)
		}
		names[name] = struct{}{}
	}
	return names
}

func assertNoMap(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	if typ == nil || seen[typ] {
		return
	}
	seen[typ] = true
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch typ.Kind() {
	case reflect.Map:
		t.Fatalf("map type %s", typ)
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			assertNoMap(t, typ.Field(i).Type, seen)
		}
	case reflect.Slice, reflect.Array:
		assertNoMap(t, typ.Elem(), seen)
	}
}

func keys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	return out
}
