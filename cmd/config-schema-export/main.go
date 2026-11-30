// Command config-schema-export generates deterministic Draft 2020-12 JSON Schemas for pure Open-Source Memoh 2.0 configs offline.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/internal/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
)

const draft202012URI = "https://json-schema.org/draft/2020-12/schema"

// JSONSchema represents a JSON Schema Draft 2020-12 node serialized deterministically via encoding/json.
type JSONSchema struct {
	Schema               string                 `json:"$schema,omitempty"`
	Title                string                 `json:"title,omitempty"`
	Description          string                 `json:"description,omitempty"`
	Type                 string                 `json:"type,omitempty"`
	Format               string                 `json:"format,omitempty"`
	Ref                  string                 `json:"$ref,omitempty"`
	AdditionalProperties any                    `json:"additionalProperties,omitempty"`
	Properties           map[string]*JSONSchema `json:"properties,omitempty"`
	Items                *JSONSchema            `json:"items,omitempty"`
	Defs                 map[string]*JSONSchema `json:"$defs,omitempty"`
}

type schemaTarget struct {
	filename string
	title    string
	cfgType  reflect.Type
}

var (
	secretType   = reflect.TypeFor[config.Secret]()
	durationType = reflect.TypeFor[time.Duration]()
	timeType     = reflect.TypeFor[time.Time]()
)

func main() {
	outPath := flag.String("out", "deploy/dev/configs", "output directory (or base config.schema.json path) for pure OSS config JSON Schemas")
	flag.Parse()

	if err := exportConfigSchemas(*outPath); err != nil {
		fmt.Fprintf(os.Stderr, "config-schema-export: %v\n", err)
		os.Exit(1)
	}
}

func exportConfigSchemas(outPath string) error {
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		return errors.New("-out path is required")
	}

	cleaned := filepath.Clean(trimmed)
	baseDir := cleaned
	baseFilename := "config.schema.json"
	if strings.HasSuffix(cleaned, ".json") {
		baseDir = filepath.Dir(cleaned)
		baseFilename = filepath.Base(cleaned)
	}
	schemasDir := filepath.Join(baseDir, "schemas")

	// 1. Export pure OSS base.yaml schema (AllInOneConfig) to <baseDir>/config.schema.json.
	if err := writeSchemaFile(baseDir, baseFilename, "Memoh 2.0 AllInOneConfig (base.yaml)", reflect.TypeFor[bootstrap.AllInOneConfig]()); err != nil {
		return err
	}

	// 2. Export pure OSS per-process schemas under <baseDir>/schemas/*.schema.json.
	targets := []schemaTarget{
		{
			filename: "oss.schema.json",
			title:    "Memoh 2.0 OSSConfig (oss.yaml)",
			cfgType:  reflect.TypeFor[bootstrap.AllInOneConfig](),
		},
		{
			filename: "api.schema.json",
			title:    "Memoh 2.0 APIConfig",
			cfgType:  reflect.TypeFor[bootstrap.APIConfig](),
		},
		{
			filename: "worker.schema.json",
			title:    "Memoh 2.0 WorkerProcessConfig",
			cfgType:  reflect.TypeFor[bootstrap.WorkerProcessConfig](),
		},
		{
			filename: "llm-relay.schema.json",
			title:    "Memoh 2.0 RelayConfig",
			cfgType:  reflect.TypeFor[bootstrap.RelayConfig](),
		},
		{
			filename: "sandbox-gateway.schema.json",
			title:    "Memoh 2.0 SandboxGatewayConfig",
			cfgType:  reflect.TypeFor[bootstrap.SandboxGatewayConfig](),
		},
		{
			filename: "tunnel-gateway.schema.json",
			title:    "Memoh 2.0 TunnelGatewayConfig",
			cfgType:  reflect.TypeFor[bootstrap.TunnelGatewayConfig](),
		},
		{
			filename: "local-allinone.schema.json",
			title:    "Memoh 2.0 AllInOneConfig",
			cfgType:  reflect.TypeFor[bootstrap.AllInOneConfig](),
		},
	}

	for _, target := range targets {
		if err := writeSchemaFile(schemasDir, target.filename, target.title, target.cfgType); err != nil {
			return err
		}
	}
	return nil
}

// BuildSchemaDocument reflects rootType into a complete Draft 2020-12 JSONSchema document.
func BuildSchemaDocument(title string, rootType reflect.Type) (*JSONSchema, error) {
	for rootType != nil && rootType.Kind() == reflect.Pointer {
		rootType = rootType.Elem()
	}
	if rootType == nil || rootType.Kind() != reflect.Struct {
		return nil, fmt.Errorf("root config type must be a struct, got %v", rootType)
	}

	b := &schemaBuilder{
		defs:     make(map[string]*JSONSchema),
		building: make(map[string]bool),
	}
	props, err := b.buildStructProperties(rootType)
	if err != nil {
		return nil, err
	}

	doc := &JSONSchema{
		Schema:               draft202012URI,
		Title:                title,
		Type:                 "object",
		AdditionalProperties: false,
		Properties:           props,
	}
	if len(b.defs) > 0 {
		doc.Defs = b.defs
	}
	return doc, nil
}

type schemaBuilder struct {
	defs     map[string]*JSONSchema
	building map[string]bool
}

func (b *schemaBuilder) buildStructProperties(structType reflect.Type) (map[string]*JSONSchema, error) {
	props := make(map[string]*JSONSchema)
	for field := range structType.Fields() {
		if !field.IsExported() {
			continue
		}

		rawJSONTag := field.Tag.Get("json")
		if rawJSONTag == "-" {
			continue
		}
		jsonName, _, _ := strings.Cut(rawJSONTag, ",")
		jsonName = strings.TrimSpace(jsonName)

		if field.Anonymous && jsonName == "" {
			ft := unwrapPointers(field.Type)
			if ft.Kind() == reflect.Struct && ft != secretType && ft != timeType {
				embeddedProps, err := b.buildStructProperties(ft)
				if err != nil {
					return nil, err
				}
				for k, v := range embeddedProps {
					if _, exists := props[k]; !exists {
						props[k] = v
					}
				}
				continue
			}
		}

		if jsonName == "" {
			jsonName = field.Name
		}

		propSchema, err := b.buildType(field.Type)
		if err != nil {
			return nil, fmt.Errorf("field %s.%s: %w", structType.Name(), field.Name, err)
		}
		if doc := strings.TrimSpace(field.Tag.Get("doc")); doc != "" {
			propCopy := *propSchema
			propCopy.Description = doc
			propSchema = &propCopy
		}
		props[jsonName] = propSchema
	}
	return props, nil
}

func (b *schemaBuilder) buildType(t reflect.Type) (*JSONSchema, error) {
	t = unwrapPointers(t)

	switch t {
	case secretType:
		return &JSONSchema{Type: "string"}, nil
	case durationType:
		return &JSONSchema{
			Type:        "string",
			Description: "Go duration string (e.g. 5s, 250ms)",
		}, nil
	case timeType:
		return &JSONSchema{
			Type:   "string",
			Format: "date-time",
		}, nil
	}

	switch t.Kind() {
	case reflect.String:
		return &JSONSchema{Type: "string"}, nil
	case reflect.Bool:
		return &JSONSchema{Type: "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint32, reflect.Uint16, reflect.Uint64:
		return &JSONSchema{Type: "integer"}, nil
	case reflect.Float32, reflect.Float64:
		return &JSONSchema{Type: "number"}, nil
	case reflect.Slice, reflect.Array:
		elemSchema, err := b.buildType(t.Elem())
		if err != nil {
			return nil, err
		}
		return &JSONSchema{
			Type:  "array",
			Items: elemSchema,
		}, nil
	case reflect.Map:
		if unwrapPointers(t.Key()).Kind() != reflect.String {
			return nil, fmt.Errorf("unsupported map key kind %s", t.Key().Kind())
		}
		valSchema, err := b.buildType(t.Elem())
		if err != nil {
			return nil, err
		}
		return &JSONSchema{
			Type:                 "object",
			AdditionalProperties: valSchema,
		}, nil
	case reflect.Struct:
		if t.Name() == "" {
			props, err := b.buildStructProperties(t)
			if err != nil {
				return nil, err
			}
			return &JSONSchema{
				Type:                 "object",
				AdditionalProperties: false,
				Properties:           props,
			}, nil
		}

		defName := schemaDefName(t)
		if _, exists := b.defs[defName]; !exists && !b.building[defName] {
			b.building[defName] = true
			props, err := b.buildStructProperties(t)
			delete(b.building, defName)
			if err != nil {
				return nil, err
			}
			b.defs[defName] = &JSONSchema{
				Type:                 "object",
				AdditionalProperties: false,
				Properties:           props,
			}
		}
		return &JSONSchema{Ref: "#/$defs/" + defName}, nil
	default:
		return nil, fmt.Errorf("unsupported reflect kind %s (%v)", t.Kind(), t)
	}
}

func unwrapPointers(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func schemaDefName(t reflect.Type) string {
	t = unwrapPointers(t)
	base := sanitizeIdent(t.Name())
	pkgPath := t.PkgPath()
	if pkgPath == "" || strings.HasSuffix(pkgPath, "/internal/bootstrap") {
		return base
	}
	pkgShort := sanitizeIdent(path.Base(pkgPath))
	if pkgShort == "" {
		return base
	}
	prefix := strings.ToUpper(pkgShort[:1]) + pkgShort[1:]
	if strings.HasPrefix(strings.ToLower(base), strings.ToLower(prefix)) {
		return base
	}
	return prefix + base
}

func sanitizeIdent(raw string) string {
	var sb strings.Builder
	upperNext := false
	for _, r := range raw {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum {
			upperNext = true
			continue
		}
		if upperNext && r >= 'a' && r <= 'z' {
			sb.WriteRune(r - ('a' - 'A'))
		} else {
			sb.WriteRune(r)
		}
		upperNext = false
	}
	return sb.String()
}

func writeSchemaFile(dir, filename, title string, cfgType reflect.Type) error {
	doc, err := BuildSchemaDocument(title, cfgType)
	if err != nil {
		return fmt.Errorf("build schema %s: %w", filename, err)
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filename, err)
	}
	encoded = append(encoded, '\n')

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create dir %q: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open root %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	if err := root.WriteFile(filename, encoded, 0o600); err != nil {
		return fmt.Errorf("write %q: %w", filepath.Join(dir, filename), err)
	}
	return nil
}
