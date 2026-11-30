package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDomainName(t *testing.T) {
	t.Parallel()

	valid := []string{"ai", "bot", "billing", "conversation", "agent2", "notifications"}
	for _, name := range valid {
		if err := ValidateDomainName(name); err != nil {
			t.Errorf("ValidateDomainName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		"a",
		"_template",
		"Bot",
		"2bot",
		"bot_v2",
		"bot-v2",
		"select",
		"default",
		"abcdefghijklmnopqrstuvwxyz",
	}
	for _, name := range invalid {
		if err := ValidateDomainName(name); err == nil {
			t.Errorf("ValidateDomainName(%q) expected error, got nil", name)
		}
	}
}

func TestScaffoldFromLiveTemplateInTempDir(t *testing.T) {
	t.Parallel()

	tmpRoot := t.TempDir()
	copyLiveTemplateToTempRoot(t, filepath.Join("..", "..", "domains", "_template"), filepath.Join(tmpRoot, "domains", "_template"))
	copyLiveTemplateToTempRoot(t, filepath.Join("..", "..", "proto", "template"), filepath.Join(tmpRoot, "proto", "template"))

	if err := Scaffold(tmpRoot, "bot"); err != nil {
		t.Fatalf("Scaffold(bot) failed: %v", err)
	}

	botDir := filepath.Join(tmpRoot, "domains", "bot")
	botProto := filepath.Join(tmpRoot, "proto", "bot", "v1", "bot.proto")

	// Verify duplicate scaffold fails cleanly without overwriting existing domain.
	if err := Scaffold(tmpRoot, "bot"); err == nil {
		t.Fatal("expected second Scaffold(bot) to fail when target directory already exists")
	}

	// Verify every generated Go file parses cleanly and contains zero leftover template placeholders.
	goFileCount := 0
	err := filepath.WalkDir(botDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		text := string(data)
		if strings.Contains(strings.ToLower(text), "template") {
			t.Errorf("generated file %s still contains leftover 'template' placeholder:\n%s", path, text)
		}
		if strings.HasSuffix(path, ".go") {
			goFileCount++
			fset := token.NewFileSet()
			if _, parseErr := parser.ParseFile(fset, path, text, parser.AllErrors); parseErr != nil {
				t.Errorf("generated Go file %s failed AST parse: %v", path, parseErr)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk generated domain: %v", err)
	}
	if goFileCount == 0 {
		t.Fatalf("expected generated Go files in %s, found 0", botDir)
	}

	// Verify generated .proto contract has zero leftover template placeholders and declares BotService.
	assertFileContains(t, botProto,
		"package bot.v1;",
		`option go_package = "github.com/felinics/memoh/v2/gen/proto/bot/v1;botv1";`,
		"service BotService",
		`permission: "bot:read"`,
	)
	protoBytes, err := os.ReadFile(botProto)
	if err != nil {
		t.Fatalf("read %s: %v", botProto, err)
	}
	if strings.Contains(strings.ToLower(string(protoBytes)), "template") {
		t.Fatalf("generated proto %s still contains leftover 'template' placeholder:\n%s", botProto, string(protoBytes))
	}

	// Spot-check package names, import paths, permissions, ConnectRPC handlers, and AGENTS.md.
	assertFileContains(t, filepath.Join(botDir, "module.go"),
		"package bot",
		`"github.com/felinics/memoh/v2/domains/bot/public"`,
		`"github.com/felinics/memoh/v2/domains/bot/internal/service"`,
		"RegisterPublic",
		"RegisterAdmin",
	)
	assertFileContains(t, filepath.Join(botDir, "public", "permissions.go"),
		`"bot:read"`,
		`"bot:write"`,
	)
	assertFileContains(t, filepath.Join(botDir, "internal", "transport", "rpc.go"),
		`"github.com/felinics/memoh/v2/gen/proto/bot/v1/botv1connect"`,
		"botv1.File_bot_v1_bot_proto",
		"botv1connect.NewBotServiceHandler",
	)
	assertFileContains(t, filepath.Join(botDir, "AGENTS.md"),
		"domains/bot",
	)
}

func copyLiveTemplateToTempRoot(t *testing.T, srcDir, dstDir string) {
	t.Helper()
	err := filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copy template from %s to %s: %v", srcDir, dstDir, err)
	}
}

func assertFileContains(t *testing.T, path string, wantSubstrings ...string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	text := string(data)
	for _, sub := range wantSubstrings {
		if !strings.Contains(text, sub) {
			t.Errorf("expected %s to contain %q, got:\n%s", path, sub, text)
		}
	}
}
