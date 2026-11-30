// Package main implements the Golden Path domain scaffolding CLI (make new-domain NAME=<domain>).
package main

import (
	"errors"
	"flag"
	"fmt"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var reValidDomainName = regexp.MustCompile(`^[a-z][a-z0-9]{1,23}$`)

const fallbackProtoTemplate = `syntax = "proto3";

package template.v1;

import "common/v1/options.proto";
import "google/protobuf/timestamp.proto";

option go_package = "github.com/felinics/memoh/v2/gen/proto/template/v1;templatev1";

// Item represents a team-scoped resource in the template domain.
message Item {
  string id = 1;
  string team_id = 2;
  string name = 3;
  string created_by = 4;
  google.protobuf.Timestamp created_at = 5;
}

// GetStatusRequest queries the status of the template domain for the active team.
message GetStatusRequest {}

// GetStatusResponse returns the status and optional sample items for the active team.
message GetStatusResponse {
  string status = 1;
  string team_id = 2;
  repeated Item items = 3;
}

// TemplateService exposes reference ConnectRPC procedures for domains/_template.
service TemplateService {
  // GetStatus verifies complete-mediation authorization and RLS team scope for the template domain.
  rpc GetStatus(GetStatusRequest) returns (GetStatusResponse) {
    option idempotency_level = NO_SIDE_EFFECTS;
    option (common.v1.method_auth) = {
      plane: PLANE_CUSTOMER
      permission: "template:read"
    };
  }
}
`

func main() {
	name := flag.String("name", "", "lowercase domain name matching ^[a-z][a-z0-9]{1,23}$")
	rootDir := flag.String("root", ".", "repository root directory containing domains/_template")
	flag.Parse()

	if err := Scaffold(*rootDir, *name); err != nil {
		fmt.Fprintf(os.Stderr, "scaffold: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("scaffolded domains/%s and proto/%s/v1/%s.proto from domains/_template\n", *name, *name, *name)
}

// ValidateDomainName verifies domain matches ^[a-z][a-z0-9]{1,23}$ and is not a Go keyword.
func ValidateDomainName(domain string) error {
	if !reValidDomainName.MatchString(domain) {
		return fmt.Errorf("invalid domain name %q: must match ^[a-z][a-z0-9]{1,23}$", domain)
	}
	if token.IsKeyword(domain) {
		return fmt.Errorf("invalid domain name %q: Go language keyword is not allowed", domain)
	}
	return nil
}

// Scaffold copies domains/_template under rootDir into domains/<domain> and generates proto/<domain>/v1/<domain>.proto.
func Scaffold(rootDir, domain string) error {
	if err := ValidateDomainName(domain); err != nil {
		return err
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("open root %q: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	const srcBase = "domains/_template"
	srcInfo, err := root.Stat(srcBase)
	if err != nil {
		return fmt.Errorf("stat %s: %w", srcBase, err)
	}
	if !srcInfo.IsDir() {
		return fmt.Errorf("%s is not a directory", srcBase)
	}

	dstBase := filepath.ToSlash(filepath.Join("domains", domain))
	if _, err := root.Stat(dstBase); err == nil {
		return fmt.Errorf("target directory %q already exists", dstBase)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat target %q: %w", dstBase, err)
	}

	protoDstDir := filepath.ToSlash(filepath.Join("proto", domain, "v1"))
	protoDstFile := filepath.ToSlash(filepath.Join(protoDstDir, domain+".proto"))
	if _, err := root.Stat(protoDstFile); err == nil {
		return fmt.Errorf("target proto %q already exists", protoDstFile)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat target proto %q: %w", protoDstFile, err)
	}

	replacer := buildPlaceholderReplacer(domain)

	err = fs.WalkDir(root.FS(), srcBase, func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relPath = filepath.ToSlash(relPath)
		subRel := strings.TrimPrefix(relPath, srcBase)
		subRel = strings.TrimPrefix(subRel, "/")

		if subRel == "" {
			return root.MkdirAll(dstBase, 0o750)
		}

		mappedSub := replacer.Replace(subRel)
		dstRel := filepath.ToSlash(filepath.Join(dstBase, mappedSub))

		if d.IsDir() {
			return root.MkdirAll(dstRel, 0o750)
		}

		raw, readErr := root.ReadFile(relPath)
		if readErr != nil {
			return fmt.Errorf("read %q: %w", relPath, readErr)
		}
		parent := filepath.ToSlash(filepath.Dir(dstRel))
		if mkErr := root.MkdirAll(parent, 0o750); mkErr != nil {
			return fmt.Errorf("mkdir %q: %w", parent, mkErr)
		}
		rendered := replacer.Replace(string(raw))
		if writeErr := root.WriteFile(dstRel, []byte(rendered), 0o600); writeErr != nil {
			return fmt.Errorf("write %q: %w", dstRel, writeErr)
		}
		return nil
	})
	if err != nil {
		return err
	}

	const protoSrcFile = "proto/template/v1/template.proto"
	protoRaw := fallbackProtoTemplate
	if rawBytes, readErr := root.ReadFile(protoSrcFile); readErr == nil {
		protoRaw = string(rawBytes)
	}
	if mkErr := root.MkdirAll(protoDstDir, 0o750); mkErr != nil {
		return fmt.Errorf("mkdir %q: %w", protoDstDir, mkErr)
	}
	renderedProto := replacer.Replace(protoRaw)
	if writeErr := root.WriteFile(protoDstFile, []byte(renderedProto), 0o600); writeErr != nil {
		return fmt.Errorf("write %q: %w", protoDstFile, writeErr)
	}
	return nil
}

func buildPlaceholderReplacer(domain string) *strings.Replacer {
	titleDomain := strings.ToUpper(domain[:1]) + domain[1:]
	upperDomain := strings.ToUpper(domain)
	return strings.NewReplacer(
		"text/template", "text/template",
		"html/template", "html/template",
		"domains/_template", "domains/"+domain,
		"domains/_Template", "domains/"+titleDomain,
		"domains/_TEMPLATE", "domains/"+upperDomain,
		"template", domain,
		"Template", titleDomain,
		"TEMPLATE", upperDomain,
	)
}
