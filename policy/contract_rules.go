package policy

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"go/ast"
	"go/doc"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

const (
	ruleExportedAPILeak       = "rule6_exported_api_leak"
	rulePublicGoDoc           = "rule7_public_godoc"
	ruleProtoAuthContract     = "rule8_proto_auth_contract"
	ruleProtoPackageNaming    = "rule_proto_package_naming"
	ruleProtoPackagePrefix    = "rule_proto_package_prefix"
	ruleProtoRootCollision    = "rule_proto_root_collision"
	protoPackagePrefix        = "memoh."
	bufLintIgnoreMarker       = "buf:lint:ignore"
	publicSubpkgName          = "public"
	spiSubpkgName             = "spi"
	reservedAuthenticatedPerm = "authenticated"
)

var (
	reservedProtoPackageSegments = map[string]bool{
		"internal":  true,
		"private":   true,
		"public":    true,
		"protected": true,
		"default":   true,
		"class":     true,
		"interface": true,
		"enum":      true,
		"std":       true,
		"package":   true,
		"import":    true,
		"struct":    true,
		"switch":    true,
		"case":      true,
		"type":      true,
		"var":       true,
		"func":      true,
		"const":     true,
		"return":    true,
	}

	forbiddenBufLintIgnores = map[string]bool{
		"RPC_REQUEST_STANDARD_NAME":  true,
		"RPC_RESPONSE_STANDARD_NAME": true,
	}

	protoPackageDeclRe = regexp.MustCompile(`^\s*package\s+([A-Za-z0-9_.]+)\s*;`)
)

type goListPackage struct {
	ImportPath string   `json:"ImportPath"`
	Export     string   `json:"Export"`
	Match      []string `json:"Match"`
}

type typeLeakWalker struct {
	pkg        *types.Package
	seen       map[types.Type]bool
	violations []Violation
	seenLeaks  map[string]bool
}

type protoPackageDecl struct {
	name string
	line int
}

type protoSourceFile struct {
	rootIdx     int
	rootPath    string
	relPath     string
	displayPath string
	packages    []protoPackageDecl
}

type protoFileOrigin struct {
	rootIdx     int
	rootPath    string
	relDir      string
	displayPath string
}

// CheckExportedAPILeaks type-checks exported declarations of all kernel/*,
// domains/*/public, and domains/*/spi packages in moduleDir and reports any
// exposed unexported or internal/ types.
func CheckExportedAPILeaks(ctx context.Context, moduleDir, module string, includeKernel bool) ([]Violation, error) {
	exports, targets, err := loadExportedPackages(ctx, moduleDir, module, includeKernel)
	if err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(pkgPath string) (io.ReadCloser, error) {
		exportFile, ok := exports[pkgPath]
		if !ok || exportFile == "" {
			return nil, fmt.Errorf("missing export archive for %s", pkgPath)
		}
		return os.Open(exportFile) //nolint:gosec // G304: exportFile is produced by `go list -export` from the local Go build cache.
	})

	var violations []Violation
	for _, pkgPath := range targets {
		tpkg, err := imp.Import(pkgPath)
		if err != nil {
			return nil, fmt.Errorf("import %s: %w", pkgPath, err)
		}
		violations = append(violations, FindPackageTypeLeaks(tpkg)...)
	}
	return violations, nil
}

// FindPackageTypeLeaks inspects all exported declarations of pkg and returns
// violations for any exposed unexported or internal/ types.
func FindPackageTypeLeaks(pkg *types.Package) []Violation {
	w := &typeLeakWalker{
		pkg:  pkg,
		seen: make(map[types.Type]bool),
	}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		w.inspectObject(obj)
	}
	return w.violations
}

// CheckGoDocCoverage verifies that every exported type, field, function, and
// method in kernel/* (when includeKernel is true), domains/*/public, and
// domains/*/spi packages has a GoDoc comment.
func CheckGoDocCoverage(moduleDir, module string, includeKernel bool) ([]Violation, error) {
	root, err := os.OpenRoot(moduleDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	dirs, err := findContractPackageDirs(root, includeKernel)
	if err != nil {
		return nil, err
	}

	var violations []Violation
	for _, relDir := range dirs {
		dirViolations, err := checkDirGoDoc(root, module, relDir)
		if err != nil {
			return nil, err
		}
		violations = append(violations, dirViolations...)
	}
	return violations, nil
}

// CheckPackageSourcesGoDoc checks GoDoc coverage across the given in-memory Go
// source files of a single package.
func CheckPackageSourcesGoDoc(relDir, pkgImportPath string, files map[string]string) ([]Violation, error) {
	fset := token.NewFileSet()
	parsed := make([]*ast.File, 0, len(files))
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		parsed = append(parsed, af)
	}

	docPkg, err := doc.NewFromFiles(fset, parsed, pkgImportPath)
	if err != nil {
		return nil, fmt.Errorf("doc %s: %w", relDir, err)
	}

	var violations []Violation
	for _, fn := range docPkg.Funcs {
		if ast.IsExported(fn.Name) && strings.TrimSpace(fn.Doc) == "" {
			violations = append(violations, newDocViolation(fset, relDir, fn.Decl.Pos(), "func "+fn.Name))
		}
	}
	for _, typ := range docPkg.Types {
		violations = append(violations, checkDocType(fset, relDir, typ)...)
	}
	return violations, nil
}

// CheckProtoPackageNaming enforces that every Protobuf file descriptor declares a
// package starting with "memoh." and containing no cross-language reserved keyword segments.
func CheckProtoPackageNaming(files ...protoreflect.FileDescriptor) []Violation {
	var violations []Violation
	for _, fd := range files {
		if fd == nil {
			continue
		}
		file := fd.Path()
		if file == "" {
			file = string(fd.Package())
		}
		violations = append(violations, validateProtoPackageName(file, 0, string(fd.Package()))...)
	}
	return violations
}

// CheckProtoSources scans all .proto source files under protoRoots and enforces
// rule_proto_package_naming: packages must start with "memoh." with no reserved keyword
// segments, and buf:lint:ignore directives for RPC_REQUEST_STANDARD_NAME /
// RPC_RESPONSE_STANDARD_NAME are hard-blocked.
func CheckProtoSources(protoRoots ...string) []Violation {
	violations := make([]Violation, 0, len(protoRoots))
	for _, protoRoot := range protoRoots {
		violations = append(violations, checkProtoSourceRoot(protoRoot)...)
	}
	return violations
}

// CheckProtoPackagePrefixes scans all .proto source files under protoRoots and
// enforces that every declared package starts with requiredPrefix (when
// non-empty) and does not match any prefix in forbiddenPrefixes.
func CheckProtoPackagePrefixes(requiredPrefix string, forbiddenPrefixes []string, protoRoots ...string) []Violation {
	var violations []Violation
	for idx, protoRoot := range protoRoots {
		files, scanViolations := scanProtoSourceRoot(idx, protoRoot, ruleProtoPackagePrefix)
		violations = append(violations, scanViolations...)
		for _, pf := range files {
			violations = append(violations, checkProtoFilePrefixes(pf, requiredPrefix, forbiddenPrefixes)...)
		}
	}
	return violations
}

// CheckProtoRootCollisions scans all .proto source files under leftRoots and
// rightRoots and reports violations if any relative .proto file path or
// declared package name collides across roots or duplicates across directories
// within a root.
func CheckProtoRootCollisions(leftRoots, rightRoots []string) []Violation {
	allRoots := make([]string, 0, len(leftRoots)+len(rightRoots))
	allRoots = append(allRoots, leftRoots...)
	allRoots = append(allRoots, rightRoots...)

	seenPaths := make(map[string]protoFileOrigin)
	seenPackages := make(map[string]protoFileOrigin)

	var violations []Violation
	for idx, protoRoot := range allRoots {
		files, scanViolations := scanProtoSourceRoot(idx, protoRoot, ruleProtoRootCollision)
		violations = append(violations, scanViolations...)
		for _, pf := range files {
			violations = append(violations, recordProtoCollisions(pf, seenPaths, seenPackages)...)
		}
	}
	return violations
}

// CheckProtoAuthDescriptors validates package naming and memoh.common.v1.service_auth /
// 4-axis memoh.common.v1.method_auth annotations across every service and RPC method declared in files.
func CheckProtoAuthDescriptors(files ...protoreflect.FileDescriptor) []Violation {
	var violations []Violation
	for _, fd := range files {
		if fd == nil {
			continue
		}
		violations = append(violations, CheckProtoPackageNaming(fd)...)
		services := fd.Services()
		for i := range services.Len() {
			violations = append(violations, CheckServiceDescriptorAuth(services.Get(i))...)
		}
	}
	return violations
}

// CheckServiceDescriptorAuth validates memoh.common.v1.service_auth and every method's 4-axis
// memoh.common.v1.method_auth rule on sd.
func CheckServiceDescriptorAuth(sd protoreflect.ServiceDescriptor) []Violation {
	if sd == nil {
		return []Violation{{
			Rule:    ruleProtoAuthContract,
			Message: "nil ServiceDescriptor",
		}}
	}
	plane, svcViolations := validateServiceAuthDescriptor(sd)
	if len(svcViolations) > 0 {
		return svcViolations
	}
	return validateServiceMethodsAuth(sd, plane)
}

// CheckServiceAuthForPlane validates sd's memoh.common.v1.service_auth and memoh.common.v1.method_auth
// rules and additionally requires that service_auth.plane matches expectedPlane.
func CheckServiceAuthForPlane(sd protoreflect.ServiceDescriptor, expectedPlane commonv1.Plane) []Violation {
	violations := CheckServiceDescriptorAuth(sd)
	if sd == nil {
		return violations
	}
	if !isValidProtoPlane(expectedPlane) {
		return append(violations, Violation{
			Rule:    ruleProtoAuthContract,
			File:    protoServiceFile(sd),
			Message: fmt.Sprintf("invalid expected plane %v for service %s", expectedPlane, sd.FullName()),
		})
	}
	plane, svcErr := extractProtoServicePlane(sd)
	if len(svcErr) == 0 && plane != expectedPlane {
		violations = append(violations, Violation{
			Rule:    ruleProtoAuthContract,
			File:    protoServiceFile(sd),
			Message: fmt.Sprintf("service %s declares plane %s, expected %s", sd.FullName(), plane, expectedPlane),
		})
	}
	return violations
}

func validateProtoPackageName(file string, line int, pkg string) []Violation {
	trimmed := strings.TrimSpace(pkg)
	if trimmed == "" {
		return []Violation{{
			Rule:    ruleProtoPackageNaming,
			File:    file,
			Line:    line,
			Message: fmt.Sprintf("protobuf package must be non-empty and start with %q (e.g. memoh.<domain>.v1)", protoPackagePrefix),
		}}
	}
	var out []Violation
	if !strings.HasPrefix(trimmed, protoPackagePrefix) || len(trimmed) <= len(protoPackagePrefix) {
		out = append(out, Violation{
			Rule:    ruleProtoPackageNaming,
			File:    file,
			Line:    line,
			Message: fmt.Sprintf("protobuf package %q must start with %q (e.g. memoh.<domain>.v1)", trimmed, protoPackagePrefix),
		})
	}
	for seg := range strings.SplitSeq(trimmed, ".") {
		if seg == "" {
			out = append(out, Violation{
				Rule:    ruleProtoPackageNaming,
				File:    file,
				Line:    line,
				Message: fmt.Sprintf("protobuf package %q contains an empty segment", trimmed),
			})
			continue
		}
		if reservedProtoPackageSegments[strings.ToLower(seg)] {
			out = append(out, Violation{
				Rule: ruleProtoPackageNaming,
				File: file,
				Line: line,
				Message: fmt.Sprintf(
					"protobuf package %q contains cross-language reserved keyword segment %q; place cluster-internal S2S protos in api/proto-internal/ with a capability-named package such as memoh.iam.authz.v1",
					trimmed,
					seg,
				),
			})
		}
	}
	return out
}

func checkProtoSourceRoot(protoRoot string) []Violation {
	root, err := os.OpenRoot(protoRoot)
	if err != nil {
		return []Violation{{
			Rule:    ruleProtoPackageNaming,
			File:    protoRoot,
			Message: fmt.Sprintf("unable to open proto root %q: %v", protoRoot, err),
		}}
	}
	defer func() { _ = root.Close() }()

	slashRoot := filepath.ToSlash(protoRoot)
	var violations []Violation
	walkErr := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		if entry.IsDir() {
			if isSkippedWalkDir(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".proto") {
			return nil
		}
		data, readErr := root.ReadFile(name)
		if readErr != nil {
			return readErr
		}
		violations = append(violations, checkProtoSourceContent(path.Join(slashRoot, name), string(data))...)
		return nil
	})
	if walkErr != nil {
		violations = append(violations, Violation{
			Rule:    ruleProtoPackageNaming,
			File:    protoRoot,
			Message: fmt.Sprintf("unable to scan proto root %q: %v", protoRoot, walkErr),
		})
	}
	return violations
}

func checkProtoSourceContent(displayPath, content string) []Violation {
	var violations []Violation
	inBlockComment := false
	foundPackage := false
	lineNum := 0

	for rawLine := range strings.SplitSeq(content, "\n") {
		lineNum++
		violations = append(violations, checkBufLintIgnoreLine(displayPath, lineNum, rawLine)...)

		var codeLine string
		codeLine, inBlockComment = stripProtoLineComments(rawLine, inBlockComment)
		if match := protoPackageDeclRe.FindStringSubmatch(codeLine); match != nil {
			foundPackage = true
			violations = append(violations, validateProtoPackageName(displayPath, lineNum, match[1])...)
		}
	}

	if !foundPackage {
		violations = append(violations, Violation{
			Rule:    ruleProtoPackageNaming,
			File:    displayPath,
			Line:    1,
			Message: fmt.Sprintf("proto file is missing a package declaration (must start with %q)", protoPackagePrefix),
		})
	}
	return violations
}

func checkBufLintIgnoreLine(displayPath string, lineNum int, line string) []Violation {
	_, rest, ok := strings.Cut(line, bufLintIgnoreMarker)
	if !ok {
		return nil
	}
	tokens := strings.FieldsFunc(rest, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	})
	var out []Violation
	for _, tok := range tokens {
		if forbiddenBufLintIgnores[tok] {
			out = append(out, Violation{
				Rule:    ruleProtoPackageNaming,
				File:    displayPath,
				Line:    lineNum,
				Message: fmt.Sprintf("forbidden buf:lint:ignore directive for %s; define dedicated RPC request/response messages instead of suppressing standard naming", tok),
			})
		}
	}
	return out
}

func stripProtoLineComments(line string, inBlock bool) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(line); {
		if inBlock {
			end := strings.Index(line[i:], "*/")
			if end < 0 {
				return sb.String(), true
			}
			i += end + 2
			inBlock = false
			continue
		}
		if strings.HasPrefix(line[i:], "//") {
			break
		}
		if strings.HasPrefix(line[i:], "/*") {
			inBlock = true
			i += 2
			continue
		}
		sb.WriteByte(line[i])
		i++
	}
	return sb.String(), inBlock
}

func scanProtoSourceRoot(rootIdx int, protoRoot, rule string) ([]protoSourceFile, []Violation) {
	root, err := os.OpenRoot(protoRoot)
	if err != nil {
		return nil, []Violation{{
			Rule:    rule,
			File:    protoRoot,
			Message: fmt.Sprintf("unable to open proto root %q: %v", protoRoot, err),
		}}
	}
	defer func() { _ = root.Close() }()

	slashRoot := filepath.ToSlash(protoRoot)
	var files []protoSourceFile
	walkErr := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		if entry.IsDir() {
			if isSkippedWalkDir(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".proto") {
			return nil
		}
		data, readErr := root.ReadFile(name)
		if readErr != nil {
			return readErr
		}
		files = append(files, protoSourceFile{
			rootIdx:     rootIdx,
			rootPath:    slashRoot,
			relPath:     name,
			displayPath: path.Join(slashRoot, name),
			packages:    extractProtoPackageDecls(string(data)),
		})
		return nil
	})
	if walkErr != nil {
		return files, []Violation{{
			Rule:    rule,
			File:    protoRoot,
			Message: fmt.Sprintf("unable to scan proto root %q: %v", protoRoot, walkErr),
		}}
	}
	return files, nil
}

func extractProtoPackageDecls(content string) []protoPackageDecl {
	var decls []protoPackageDecl
	inBlockComment := false
	lineNum := 0
	for rawLine := range strings.SplitSeq(content, "\n") {
		lineNum++
		var codeLine string
		codeLine, inBlockComment = stripProtoLineComments(rawLine, inBlockComment)
		if match := protoPackageDeclRe.FindStringSubmatch(codeLine); match != nil {
			decls = append(decls, protoPackageDecl{
				name: strings.TrimSpace(match[1]),
				line: lineNum,
			})
		}
	}
	return decls
}

func checkProtoFilePrefixes(pf protoSourceFile, requiredPrefix string, forbiddenPrefixes []string) []Violation {
	req := strings.TrimSpace(requiredPrefix)
	if len(pf.packages) == 0 {
		msg := "proto file is missing a package declaration"
		if req != "" {
			msg = fmt.Sprintf("proto file is missing a package declaration (must start with %q)", req)
		}
		return []Violation{{
			Rule:    ruleProtoPackagePrefix,
			File:    pf.displayPath,
			Line:    1,
			Message: msg,
		}}
	}

	var out []Violation
	for _, decl := range pf.packages {
		if req != "" && !matchesRequiredProtoPrefix(decl.name, req) {
			out = append(out, Violation{
				Rule:    ruleProtoPackagePrefix,
				File:    pf.displayPath,
				Line:    decl.line,
				Message: fmt.Sprintf("protobuf package %q must start with required prefix %q", decl.name, req),
			})
		}
		for _, forbidden := range forbiddenPrefixes {
			forb := strings.TrimSpace(forbidden)
			if forb != "" && matchesForbiddenProtoPrefix(decl.name, forb) {
				out = append(out, Violation{
					Rule:    ruleProtoPackagePrefix,
					File:    pf.displayPath,
					Line:    decl.line,
					Message: fmt.Sprintf("protobuf package %q must not use reserved prefix %q", decl.name, forb),
				})
			}
		}
	}
	return out
}

func matchesRequiredProtoPrefix(pkg, requiredPrefix string) bool {
	base := strings.TrimSuffix(strings.TrimSpace(requiredPrefix), ".")
	if base == "" {
		return true
	}
	dotPrefix := base + "."
	return strings.HasPrefix(pkg, dotPrefix) && len(pkg) > len(dotPrefix)
}

func matchesForbiddenProtoPrefix(pkg, forbiddenPrefix string) bool {
	base := strings.TrimSuffix(strings.TrimSpace(forbiddenPrefix), ".")
	if base == "" {
		return false
	}
	return pkg == base || strings.HasPrefix(pkg, base+".")
}

func recordProtoCollisions(
	pf protoSourceFile,
	seenPaths, seenPackages map[string]protoFileOrigin,
) []Violation {
	var out []Violation
	origin := protoFileOrigin{
		rootIdx:     pf.rootIdx,
		rootPath:    pf.rootPath,
		relDir:      path.Dir(pf.relPath),
		displayPath: pf.displayPath,
	}

	if prev, exists := seenPaths[pf.relPath]; exists {
		out = append(out, Violation{
			Rule:    ruleProtoRootCollision,
			File:    pf.displayPath,
			Line:    1,
			Message: fmt.Sprintf("proto file path %q collides with %s", pf.relPath, prev.displayPath),
		})
	} else {
		seenPaths[pf.relPath] = origin
	}

	for _, decl := range pf.packages {
		prev, exists := seenPackages[decl.name]
		if !exists {
			seenPackages[decl.name] = origin
			continue
		}
		if prev.rootIdx != pf.rootIdx {
			out = append(out, Violation{
				Rule: ruleProtoRootCollision,
				File: pf.displayPath,
				Line: decl.line,
				Message: fmt.Sprintf(
					"protobuf package %q collides across proto roots (%s and %s)",
					decl.name,
					prev.displayPath,
					pf.displayPath,
				),
			})
			continue
		}
		if prev.relDir != origin.relDir {
			out = append(out, Violation{
				Rule: ruleProtoRootCollision,
				File: pf.displayPath,
				Line: decl.line,
				Message: fmt.Sprintf(
					"protobuf package %q is duplicated across directories within root %q (%s and %s)",
					decl.name,
					pf.rootPath,
					prev.displayPath,
					pf.displayPath,
				),
			})
		}
	}
	return out
}

func validateServiceAuthDescriptor(sd protoreflect.ServiceDescriptor) (commonv1.Plane, []Violation) {
	return extractProtoServicePlane(sd)
}

func extractProtoServicePlane(sd protoreflect.ServiceDescriptor) (commonv1.Plane, []Violation) {
	file := protoServiceFile(sd)
	opts := sd.Options()
	if opts == nil || !proto.HasExtension(opts, commonv1.E_ServiceAuth) {
		return commonv1.Plane_PLANE_UNSPECIFIED, []Violation{{
			Rule:    ruleProtoAuthContract,
			File:    file,
			Message: fmt.Sprintf("service %s is missing mandatory (memoh.common.v1.service_auth) option", sd.FullName()),
		}}
	}
	ext, ok := proto.GetExtension(opts, commonv1.E_ServiceAuth).(*commonv1.ServiceAuthRule)
	if !ok || ext == nil {
		return commonv1.Plane_PLANE_UNSPECIFIED, []Violation{{
			Rule:    ruleProtoAuthContract,
			File:    file,
			Message: fmt.Sprintf("service %s has invalid (memoh.common.v1.service_auth) extension", sd.FullName()),
		}}
	}
	plane := ext.GetPlane()
	if !isValidProtoPlane(plane) {
		return plane, []Violation{{
			Rule:    ruleProtoAuthContract,
			File:    file,
			Message: fmt.Sprintf("service %s has invalid plane %v in (memoh.common.v1.service_auth)", sd.FullName(), plane),
		}}
	}
	return plane, nil
}

func validateServiceMethodsAuth(sd protoreflect.ServiceDescriptor, plane commonv1.Plane) []Violation {
	file := protoServiceFile(sd)
	methods := sd.Methods()
	var out []Violation
	for i := range methods.Len() {
		md := methods.Get(i)
		proc := "/" + string(sd.FullName()) + "/" + string(md.Name())
		if msg := validateProtoMethodRule(plane, proc, md); msg != "" {
			out = append(out, Violation{
				Rule:    ruleProtoAuthContract,
				File:    file,
				Message: msg,
			})
		}
	}
	return out
}

func validateProtoMethodRule(plane commonv1.Plane, proc string, md protoreflect.MethodDescriptor) string {
	opts := md.Options()
	if opts == nil || !proto.HasExtension(opts, commonv1.E_MethodAuth) {
		return fmt.Sprintf("procedure %s is missing mandatory (memoh.common.v1.method_auth) option", proc)
	}
	ext, ok := proto.GetExtension(opts, commonv1.E_MethodAuth).(*commonv1.MethodAuthRule)
	if !ok || ext == nil {
		return fmt.Sprintf("procedure %s has invalid (memoh.common.v1.method_auth) extension", proc)
	}
	rawPerm := ext.GetPermission()
	if rawPerm != strings.TrimSpace(rawPerm) {
		return fmt.Sprintf("procedure %s permission %q must not have leading or trailing whitespace", proc, rawPerm)
	}
	switch ext.GetAuth() {
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC:
		return validateProtoPublicMethod(plane, proc, ext)
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED:
		return validateProtoRequiredMethod(plane, proc, ext)
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_UNSPECIFIED:
		return fmt.Sprintf("procedure %s has AUTH_REQUIREMENT_UNSPECIFIED in (memoh.common.v1.method_auth)", proc)
	default:
		return fmt.Sprintf("procedure %s has unknown auth requirement %v in (memoh.common.v1.method_auth)", proc, ext.GetAuth())
	}
}

func validateProtoPublicMethod(plane commonv1.Plane, proc string, ext *commonv1.MethodAuthRule) string {
	if plane == commonv1.Plane_PLANE_INTERNAL {
		return fmt.Sprintf("PLANE_INTERNAL procedure %s must not use AUTH_REQUIREMENT_PUBLIC", proc)
	}
	if ext.GetScope() != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Sprintf("AUTH_REQUIREMENT_PUBLIC procedure %s must not set scope (%s)", proc, ext.GetScope())
	}
	if ext.GetAllowMachine() {
		return fmt.Sprintf("AUTH_REQUIREMENT_PUBLIC procedure %s must not set allow_machine=true", proc)
	}
	if ext.GetPermission() != "" {
		return fmt.Sprintf("AUTH_REQUIREMENT_PUBLIC procedure %s must not set permission %q", proc, ext.GetPermission())
	}
	return ""
}

func validateProtoRequiredMethod(plane commonv1.Plane, proc string, ext *commonv1.MethodAuthRule) string {
	switch plane {
	case commonv1.Plane_PLANE_INTERNAL:
		return validateProtoInternalMethod(proc, ext)
	case commonv1.Plane_PLANE_STAFF:
		return validateProtoStaffMethod(proc, ext)
	case commonv1.Plane_PLANE_CUSTOMER:
		return validateProtoCustomerMethod(proc, ext)
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return fmt.Sprintf("procedure %s has PLANE_UNSPECIFIED", proc)
	default:
		return fmt.Sprintf("procedure %s has unsupported plane %v", proc, plane)
	}
}

func validateProtoInternalMethod(proc string, ext *commonv1.MethodAuthRule) string {
	if ext.GetScope() != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Sprintf("PLANE_INTERNAL procedure %s must not set scope (%s)", proc, ext.GetScope())
	}
	if ext.GetAllowMachine() {
		return fmt.Sprintf("PLANE_INTERNAL procedure %s must not set allow_machine=true", proc)
	}
	if ext.GetPermission() != "" {
		return fmt.Sprintf("PLANE_INTERNAL procedure %s must not set permission %q", proc, ext.GetPermission())
	}
	return ""
}

func validateProtoStaffMethod(proc string, ext *commonv1.MethodAuthRule) string {
	if ext.GetScope() != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Sprintf("PLANE_STAFF procedure %s must not set scope (%s)", proc, ext.GetScope())
	}
	if ext.GetAllowMachine() {
		return fmt.Sprintf("PLANE_STAFF procedure %s must not set allow_machine=true", proc)
	}
	perm := ext.GetPermission()
	if perm != "" && (!strings.HasPrefix(perm, authctx.StaffPermissionPrefix) || len(perm) <= len(authctx.StaffPermissionPrefix)) {
		return fmt.Sprintf("PLANE_STAFF procedure %s permission must start with %q, got %q", proc, authctx.StaffPermissionPrefix, perm)
	}
	return ""
}

func validateProtoCustomerMethod(proc string, ext *commonv1.MethodAuthRule) string {
	perm := ext.GetPermission()
	switch ext.GetScope() {
	case commonv1.AuthScope_AUTH_SCOPE_ACCOUNT:
		if !ext.GetAllowMachine() {
			if perm != "" {
				return fmt.Sprintf("AUTH_SCOPE_ACCOUNT procedure %s with allow_machine=false must omit permission, got %q", proc, perm)
			}
			return ""
		}
		return validateProtoCustomerPermission(proc, perm)
	case commonv1.AuthScope_AUTH_SCOPE_TEAM:
		return validateProtoCustomerPermission(proc, perm)
	case commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED:
		return fmt.Sprintf("PLANE_CUSTOMER procedure %s requires AUTH_SCOPE_ACCOUNT or AUTH_SCOPE_TEAM", proc)
	default:
		return fmt.Sprintf("PLANE_CUSTOMER procedure %s has unsupported scope %v", proc, ext.GetScope())
	}
}

func validateProtoCustomerPermission(proc, perm string) string {
	if perm == "" {
		return fmt.Sprintf("PLANE_CUSTOMER procedure %s requires a non-empty permission", proc)
	}
	if perm == string(authctx.Public) || perm == reservedAuthenticatedPerm || strings.HasPrefix(perm, authctx.StaffPermissionPrefix) {
		return fmt.Sprintf("PLANE_CUSTOMER procedure %s must not use reserved or staff permission %q", proc, perm)
	}
	return ""
}

func isValidProtoPlane(plane commonv1.Plane) bool {
	switch plane {
	case commonv1.Plane_PLANE_CUSTOMER,
		commonv1.Plane_PLANE_STAFF,
		commonv1.Plane_PLANE_INTERNAL:
		return true
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return false
	default:
		return false
	}
}

func protoServiceFile(sd protoreflect.ServiceDescriptor) string {
	if fd := sd.ParentFile(); fd != nil && fd.Path() != "" {
		return fd.Path()
	}
	return string(sd.FullName())
}

func loadExportedPackages(ctx context.Context, moduleDir, module string, includeKernel bool) (map[string]string, []string, error) {
	cmd := buildGoListCommand(ctx, moduleDir, includeKernel)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("go list -export: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	exports := make(map[string]string)
	var targets []string
	dec := jsontext.NewDecoder(&stdout)
	for {
		var pkg goListPackage
		if err := json.UnmarshalDecode(dec, &pkg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, nil, fmt.Errorf("decode go list output: %w", err)
		}
		if pkg.Export != "" {
			exports[pkg.ImportPath] = pkg.Export
		}
		if len(pkg.Match) > 0 && isContractImportPath(pkg.ImportPath, module, includeKernel) {
			targets = append(targets, pkg.ImportPath)
		}
	}
	slices.Sort(targets)
	return exports, targets, nil
}

func buildGoListCommand(ctx context.Context, moduleDir string, includeKernel bool) *exec.Cmd {
	var cmd *exec.Cmd
	if includeKernel {
		cmd = exec.CommandContext(ctx, "go", "list", "-export", "-json", "-deps", "./kernel/...", "./domains/...")
	} else {
		cmd = exec.CommandContext(ctx, "go", "list", "-export", "-json", "-deps", "./domains/...")
	}
	cmd.Dir = moduleDir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	return cmd
}

func isContractImportPath(pkgPath, module string, includeKernel bool) bool {
	if includeKernel && (pkgPath == module+"/kernel" || strings.HasPrefix(pkgPath, module+"/kernel/")) {
		return true
	}
	rest, ok := strings.CutPrefix(pkgPath, module+"/domains/")
	if !ok || rest == "" {
		return false
	}
	_, sub, hasSlash := strings.Cut(rest, "/")
	return hasSlash && isDomainContractSubpkg(sub)
}

func isDomainContractSubpkg(sub string) bool {
	return sub == publicSubpkgName || strings.HasPrefix(sub, publicSubpkgName+"/") ||
		sub == spiSubpkgName || strings.HasPrefix(sub, spiSubpkgName+"/")
}

func (w *typeLeakWalker) inspectObject(obj types.Object) {
	switch o := obj.(type) {
	case *types.Const:
		w.walkType("const "+o.Name(), o.Type())
	case *types.Var:
		w.walkType("var "+o.Name(), o.Type())
	case *types.Func:
		w.walkType("func "+o.Name(), o.Type())
	case *types.TypeName:
		w.inspectTypeName(o)
	}
}

func (w *typeLeakWalker) inspectTypeName(obj *types.TypeName) {
	if alias, ok := obj.Type().(*types.Alias); ok {
		if list := alias.TypeParams(); list != nil {
			for tp := range list.TypeParams() {
				w.walkType("type "+obj.Name()+"["+tp.Obj().Name()+"]", tp.Constraint())
			}
		}
		// Check the aliased target's own declaration without recursing into
		// phantom type arguments (e.g. type UserID = typeid.ID[userPrefix]).
		switch target := types.Unalias(alias).(type) {
		case *types.Named:
			w.checkTypeName("type "+obj.Name(), target.Obj())
			if target.Obj().Pkg() != nil && isInternalImportPath(target.Obj().Pkg().Path()) {
				w.inspectNamedMembers(obj.Name(), target)
			}
		default:
			w.walkType("type "+obj.Name(), alias.Rhs())
		}
		return
	}
	named, ok := obj.Type().(*types.Named)
	if !ok {
		return
	}
	if list := named.TypeParams(); list != nil {
		for tp := range list.TypeParams() {
			w.walkType("type "+obj.Name()+"["+tp.Obj().Name()+"]", tp.Constraint())
		}
	}
	w.inspectNamedMembers(obj.Name(), named)
}

func (w *typeLeakWalker) inspectNamedMembers(owner string, named *types.Named) {
	switch u := named.Underlying().(type) {
	case *types.Struct:
		w.inspectStructFields(owner, u)
	case *types.Interface:
		w.inspectInterface(owner, u)
		return
	}
	w.inspectMethods(owner, named)
}

func (w *typeLeakWalker) inspectStructFields(owner string, st *types.Struct) {
	for f := range st.Fields() {
		if f.Embedded() && !f.Exported() {
			if inner, ok := embeddedStructType(f.Type()); ok {
				w.inspectStructFields(owner, inner)
			}
			continue
		}
		if !f.Exported() {
			continue
		}
		w.walkType("field "+owner+"."+f.Name(), f.Type())
	}
}

func (w *typeLeakWalker) inspectInterface(owner string, iface *types.Interface) {
	for m := range iface.Methods() {
		if m.Exported() {
			w.walkType("method "+owner+"."+m.Name(), m.Type())
		}
	}
	for emb := range iface.EmbeddedTypes() {
		w.walkType("embed "+owner, emb)
	}
}

func (w *typeLeakWalker) inspectMethods(owner string, named *types.Named) {
	pointers := types.NewMethodSet(types.NewPointer(named))
	for sel := range pointers.Methods() {
		m := sel.Obj()
		if !m.Exported() {
			continue
		}
		w.walkType("method "+owner+"."+m.Name(), m.Type())
	}
}

func (w *typeLeakWalker) walkType(contextLabel string, t types.Type) {
	clear(w.seen)
	w.walk(contextLabel, t)
}

func (w *typeLeakWalker) walk(label string, t types.Type) {
	if t == nil || w.seen[t] {
		return
	}
	w.seen[t] = true

	switch tt := t.(type) {
	case *types.Named:
		w.checkTypeName(label, tt.Obj())
		for arg := range tt.TypeArgs().Types() {
			w.walk(label, arg)
		}
	case *types.Alias:
		// An alias is a name of its own: whatever it stands for is exposed on
		// purpose; only flag if the alias itself is unexported or internal.
		w.checkTypeName(label, tt.Obj())
		for arg := range tt.TypeArgs().Types() {
			w.walk(label, arg)
		}
	case *types.Map:
		w.walk(label, tt.Key())
		w.walk(label, tt.Elem())
	case interface{ Elem() types.Type }:
		w.walk(label, tt.Elem())
	case *types.Signature:
		w.walkTuple(label, tt.Params())
		w.walkTuple(label, tt.Results())
	default:
		w.walkAggregateType(label, tt)
	}
}

func (w *typeLeakWalker) walkAggregateType(label string, t types.Type) {
	switch tt := t.(type) {
	case *types.Struct:
		for f := range tt.Fields() {
			if f.Exported() {
				w.walk(label, f.Type())
			}
		}
	case *types.Interface:
		for m := range tt.ExplicitMethods() {
			if m.Exported() {
				w.walk(label, m.Type())
			}
		}
		for emb := range tt.EmbeddedTypes() {
			w.walk(label, emb)
		}
	case *types.Union:
		for term := range tt.Terms() {
			w.walk(label, term.Type())
		}
	case *types.TypeParam:
		w.walk(label, tt.Constraint())
	}
}

func (w *typeLeakWalker) walkTuple(label string, tuple *types.Tuple) {
	for v := range tuple.Variables() {
		w.walk(label, v.Type())
	}
}

func (w *typeLeakWalker) checkTypeName(label string, obj *types.TypeName) {
	if obj == nil || obj.Pkg() == nil {
		return
	}
	pkgPath := obj.Pkg().Path()
	var detail string
	switch {
	case isInternalImportPath(pkgPath):
		detail = "internal type " + pkgPath + "." + obj.Name()
	case !obj.Exported():
		detail = "unexported type " + obj.Name()
	default:
		return
	}
	if w.seenLeaks == nil {
		w.seenLeaks = make(map[string]bool)
	}
	key := label + "|" + detail
	if w.seenLeaks[key] {
		return
	}
	w.seenLeaks[key] = true
	w.violations = append(w.violations, Violation{
		Rule:    ruleExportedAPILeak,
		File:    w.pkg.Path(),
		Message: fmt.Sprintf("%s exposes %s", label, detail),
	})
}

func embeddedStructType(t types.Type) (*types.Struct, bool) {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	st, ok := t.Underlying().(*types.Struct)
	return st, ok
}

func isInternalImportPath(pkgPath string) bool {
	return strings.HasSuffix(pkgPath, "/internal") || strings.Contains(pkgPath, "/internal/")
}

func findContractPackageDirs(root *os.Root, includeKernel bool) ([]string, error) {
	var dirs []string
	seen := make(map[string]bool)
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || name == "." {
			return walkErr
		}
		if entry.IsDir() {
			if isSkippedWalkDir(entry.Name()) {
				return fs.SkipDir
			}
			if _, statErr := root.Stat(path.Join(name, "go.mod")); statErr == nil {
				return fs.SkipDir
			} else if !os.IsNotExist(statErr) {
				return statErr
			}
			return nil
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		relDir := path.Dir(name)
		if !seen[relDir] && isContractRelDir(relDir, includeKernel) {
			seen[relDir] = true
			dirs = append(dirs, relDir)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(dirs)
	return dirs, nil
}

func isContractRelDir(relDir string, includeKernel bool) bool {
	if includeKernel && (relDir == "kernel" || strings.HasPrefix(relDir, "kernel/")) {
		return true
	}
	rest, ok := strings.CutPrefix(relDir, "domains/")
	if !ok || rest == "" {
		return false
	}
	_, sub, hasSlash := strings.Cut(rest, "/")
	return hasSlash && isDomainContractSubpkg(sub)
}

func checkDirGoDoc(root *os.Root, module, relDir string) ([]Violation, error) {
	entries, err := fs.ReadDir(root.FS(), relDir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", relDir, err)
	}

	files := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		relFile := path.Join(relDir, entry.Name())
		data, readErr := root.ReadFile(relFile)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", relFile, readErr)
		}
		files[relFile] = string(data)
	}
	if len(files) == 0 {
		return nil, nil
	}
	return CheckPackageSourcesGoDoc(relDir, path.Join(module, relDir), files)
}

func checkDocType(fset *token.FileSet, relDir string, typ *doc.Type) []Violation {
	var out []Violation
	if ast.IsExported(typ.Name) && strings.TrimSpace(typ.Doc) == "" {
		out = append(out, newDocViolation(fset, relDir, typ.Decl.Pos(), "type "+typ.Name))
	}
	for _, spec := range typ.Decl.Specs {
		typeSpec, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}
		switch def := typeSpec.Type.(type) {
		case *ast.StructType:
			out = append(out, checkDocFields(fset, relDir, typ.Name, def.Fields)...)
		case *ast.InterfaceType:
			out = append(out, checkDocFields(fset, relDir, typ.Name, def.Methods)...)
		}
	}
	for _, fn := range typ.Funcs {
		if ast.IsExported(fn.Name) && strings.TrimSpace(fn.Doc) == "" {
			out = append(out, newDocViolation(fset, relDir, fn.Decl.Pos(), "func "+fn.Name))
		}
	}
	for _, method := range typ.Methods {
		if ast.IsExported(method.Name) && strings.TrimSpace(method.Doc) == "" {
			out = append(out, newDocViolation(fset, relDir, method.Decl.Pos(), "method "+typ.Name+"."+method.Name))
		}
	}
	return out
}

func checkDocFields(fset *token.FileSet, relDir, typeName string, fields *ast.FieldList) []Violation {
	if fields == nil {
		return nil
	}
	var out []Violation
	for _, field := range fields.List {
		if len(field.Names) == 0 || hasDocText(field.Doc) || hasDocText(field.Comment) {
			continue
		}
		for _, name := range field.Names {
			if name.IsExported() {
				out = append(out, newDocViolation(fset, relDir, name.Pos(), typeName+"."+name.Name))
			}
		}
	}
	return out
}

func hasDocText(cg *ast.CommentGroup) bool {
	return cg != nil && strings.TrimSpace(cg.Text()) != ""
}

func newDocViolation(fset *token.FileSet, relDir string, pos token.Pos, symbol string) Violation {
	p := fset.Position(pos)
	file := p.Filename
	if file == "" {
		file = relDir
	}
	return Violation{
		Rule:    rulePublicGoDoc,
		File:    file,
		Line:    p.Line,
		Message: symbol + " has no GoDoc comment",
	}
}
