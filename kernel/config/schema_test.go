package config_test

import (
	"encoding/json/v2"
	"reflect"
	"testing"

	"github.com/felinics/memoh/v2/kernel/config"
)

type opaqueMapConfig struct {
	Driver       string         `json:"driver" doc:"Active driver name"`
	DriverConfig map[string]any `json:"driver_config,omitzero" doc:"Opaque driver-specific configuration"`
}

func TestBuildJSONSchemaDocumentSupportsMapStringAny(t *testing.T) {
	t.Parallel()

	doc, err := config.BuildJSONSchemaDocument("Opaque Map Config", reflect.TypeFor[opaqueMapConfig]())
	if err != nil {
		t.Fatalf("BuildJSONSchemaDocument failed: %v", err)
	}

	prop := doc.Properties["driver_config"]
	if prop == nil {
		t.Fatal("expected driver_config property in schema")
	}
	if prop.Type != "object" {
		t.Fatalf("driver_config.Type = %q, want object", prop.Type)
	}
	valSchema, ok := prop.AdditionalProperties.(*config.JSONSchema)
	if !ok || valSchema == nil {
		t.Fatalf("expected *JSONSchema for additionalProperties, got %T (%+v)", prop.AdditionalProperties, prop.AdditionalProperties)
	}

	encoded, err := json.Marshal(prop)
	if err != nil {
		t.Fatalf("marshal driver_config schema: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("unmarshal driver_config schema: %v", err)
	}
	ap, ok := raw["additionalProperties"].(map[string]any)
	if !ok || len(ap) != 0 {
		t.Fatalf("expected additionalProperties to serialize as {}, got %#v", raw["additionalProperties"])
	}
}
