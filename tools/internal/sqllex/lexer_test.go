package sqllex

import (
	"slices"
	"testing"
)

func TestTokenizeModesAndComments(t *testing.T) {
	t.Parallel()

	src := `
-- line comment with 'unclosed quote
/* outer /* nested */ comment */
DO $body$
BEGIN
    PERFORM 'hello ''world''';
END
$body$;
SELECT "Mixed""Ident", col::text, $1, -42.5, a <> b;
`

	toks := Tokenize(src, Options{DollarMode: DollarQuoteToken})
	stmts := SplitTokensOnSemicolon(toks)
	if len(stmts) != 2 {
		t.Fatalf("expected 2 statements in DollarQuoteToken mode, got %d", len(stmts))
	}
	if !IsWord(stmts[0], 0, "do") || stmts[0][1].Kind != KindDollarString || stmts[0][1].Text == "" {
		t.Fatalf("unexpected DO tokens: %+v", stmts[0])
	}
	if got := stmts[1][1]; got.Kind != KindQuotedIdent || got.Text != `Mixed"Ident` {
		t.Fatalf("unexpected quoted ident: %+v", got)
	}
	if got := FormatTokens(stmts[1]); got != `SELECT "Mixed""Ident", col::text, $1, -42.5, a <> b` {
		t.Fatalf("FormatTokens mismatch: %q", got)
	}

	opaque := Tokenize(src, Options{DollarMode: DollarQuoteOpaque, RedactStringLiteral: true})
	opaqueStmts := SplitTokensOnSemicolon(opaque)
	if len(opaqueStmts) != 2 || opaqueStmts[0][1].Kind != KindString || opaqueStmts[0][1].Text != "$$" {
		t.Fatalf("unexpected DollarQuoteOpaque tokens: %+v", opaqueStmts[0])
	}

	unwrapped := Tokenize(src, Options{DollarMode: DollarQuoteUnwrap, RedactStringLiteral: true})
	unwrappedStmts := SplitTokensOnSemicolon(unwrapped)
	if len(unwrappedStmts) != 3 {
		t.Fatalf("expected 3 statements when unwrapping DO block, got %d: %+v", len(unwrappedStmts), unwrappedStmts)
	}
	if got := unwrappedStmts[0][len(unwrappedStmts[0])-1]; got.Kind != KindString || got.Text != "''" {
		t.Fatalf("expected redacted single-quoted string token, got %+v", got)
	}
}

func TestTableRefAndTokenHelpers(t *testing.T) {
	t.Parallel()

	toks := Tokenize(`CREATE TABLE "Cloud".My_Table (id uuid, payload jsonb[], CHECK (status IN ('A', 'B')))`, Options{})
	ref, nextIdx, ok := ReadTableRef(toks, 2)
	if !ok {
		t.Fatal("expected ReadTableRef to succeed")
	}
	if ref.Schema != "cloud" || ref.Table != "my_table" {
		t.Fatalf("unexpected ref: %+v", ref)
	}
	if ref.NormSchema() != "cloud" || ref.Canonical() != "cloud.my_table" || ref.QualifiedKey() != "cloud.my_table" {
		t.Fatalf("unexpected ref formatting: norm=%q canonical=%q key=%q", ref.NormSchema(), ref.Canonical(), ref.QualifiedKey())
	}

	pubRef := TableRef{Table: "iam_users"}
	if pubRef.NormSchema() != DefaultSchema || pubRef.Canonical() != "iam_users" || pubRef.QualifiedKey() != "public.iam_users" {
		t.Fatalf("unexpected public ref formatting: %+v", pubRef)
	}

	closeIdx := FindMatchingParen(toks, nextIdx)
	if closeIdx <= nextIdx {
		t.Fatalf("expected matching paren after %d, got %d", nextIdx, closeIdx)
	}
	items := SplitTopLevelComma(toks[nextIdx+1 : closeIdx])
	if len(items) != 3 {
		t.Fatalf("expected 3 top-level comma items, got %d", len(items))
	}
	idents := ParseIdentList(toks[nextIdx+1 : closeIdx])
	if !slices.Equal(idents, []string{"id", "payload", "check"}) {
		t.Fatalf("unexpected ParseIdentList result: %v", idents)
	}
}

func TestSanitizersAndGooseSection(t *testing.T) {
	t.Parallel()

	stripped := StripComments("SELECT '-- keep' /* drop /* nested */ */ -- line\nFROM t;")
	if stripped != "SELECT '-- keep'   \nFROM t;" {
		t.Fatalf("unexpected StripComments output: %q", stripped)
	}

	sanitized := SanitizeKeepDollarBodies("DO $x$ GRANT SELECT ON 'audit_x' /* c */ TO r; $x$")
	if sanitized != "DO   GRANT SELECT ON ''   TO r;  " {
		t.Fatalf("unexpected SanitizeKeepDollarBodies output: %q", sanitized)
	}

	if got := NormalizeIdentifierRef(`  "Public"."Audit_Events" extra `); got != "public.audit_events" {
		t.Fatalf("unexpected NormalizeIdentifierRef: %q", got)
	}

	mig := "-- header\n-- +goose Up\nSELECT 1;\n-- +goose Down\nDROP TABLE x;\n"
	up, ok := ExtractGooseUpSection(mig)
	if !ok || up != "SELECT 1;" {
		t.Fatalf("unexpected ExtractGooseUpSection: ok=%v up=%q", ok, up)
	}
	if _, ok := ExtractGooseUpSection("SELECT 1;"); ok {
		t.Fatal("expected missing goose Up section to return false")
	}
}

func TestByteSkipHelpers(t *testing.T) {
	t.Parallel()

	line := "-- comment text\nSELECT 1"
	if got := SkipLineComment(line, 0); line[got:] != "\nSELECT 1" {
		t.Fatalf("SkipLineComment remainder = %q", line[got:])
	}

	block := "/* outer /* nested */ tail */SELECT 1"
	if got := SkipBlockComment(block, 0); block[got:] != "SELECT 1" {
		t.Fatalf("SkipBlockComment remainder = %q", block[got:])
	}

	sq := "'it''s;ok'rest"
	if got := SkipSingleQuoted(sq, 0); sq[got:] != "rest" {
		t.Fatalf("SkipSingleQuoted remainder = %q", sq[got:])
	}

	dq := `"col""name"rest`
	if got := SkipDoubleQuoted(dq, 0); dq[got:] != "rest" {
		t.Fatalf("SkipDoubleQuoted remainder = %q", dq[got:])
	}

	dollar := "$tag$body;with;semicolons$tag$after"
	if got, ok := SkipDollarQuoted(dollar, 0); !ok || dollar[got:] != "after" {
		t.Fatalf("SkipDollarQuoted = (%d, %v, rem=%q)", got, ok, dollar[got:])
	}
	if got, ok := SkipDollarQuoted("$1", 0); ok || got != 0 {
		t.Fatalf("SkipDollarQuoted($1) = (%d, %v), want (0, false)", got, ok)
	}
}
