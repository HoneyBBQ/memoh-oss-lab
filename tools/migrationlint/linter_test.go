package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowedTablePrefixMapping(t *testing.T) {
	t.Parallel()

	want := map[string]string{
		"iam":           "iam_",
		"audit":         "audit_",
		"billing":       "bill_",
		"llm":           "llm_",
		"webhook":       "wh_",
		"notifications": "notif_",
		"analytics":     "analytics_",
		"bot":           "bot_",
		"conversation":  "conversation_",
	}
	for domain, prefix := range want {
		if got := AllowedTablePrefix(domain); got != prefix {
			t.Errorf("AllowedTablePrefix(%q) = %q, want %q", domain, got, prefix)
		}
	}
}

func TestLintMigrationsCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		files          map[string]string
		wantCheckMatch string
	}{
		{
			name: "valid_tenant_rls_exempt_sys_tables_and_append_only_audit_grants",
			files: map[string]string{
				"platform/001_init.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sys_domain_events (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);

CREATE TABLE event_inbox (
    consumer_name TEXT NOT NULL,
    event_id UUID NOT NULL,
    team_id UUID,
    PRIMARY KEY (consumer_name, event_id)
);

CREATE TABLE river_job (
    id BIGINT PRIMARY KEY,
    team_id UUID
);

CREATE TABLE iam_members (
    team_id UUID NOT NULL,
    user_id UUID NOT NULL,
    PRIMARY KEY (team_id, user_id)
);

ALTER TABLE iam_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_members FORCE ROW LEVEL SECURITY;

CREATE TABLE audit_team_events (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);

ALTER TABLE audit_team_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_team_events FORCE ROW LEVEL SECURITY;

DO $$
BEGIN
    GRANT SELECT, INSERT ON audit_team_events TO role_app_tenant;
END
$$;

-- +goose Down
DROP TABLE IF EXISTS audit_team_events;
`,
			},
		},
		{
			name: "valid_rls_enabled_in_follow_up_migration_same_db_dir",
			files: map[string]string{
				"product/001_create_bots.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bot_agents (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);
`,
				"product/002_rls_bots.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

ALTER TABLE bot_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE bot_agents FORCE ROW LEVEL SECURITY;
`,
			},
		},
		{
			name: "invalid_missing_lock_timeout_in_up_section",
			files: map[string]string{
				"platform/001_bad_timeout.sql": `-- +goose Up
-- SET lock_timeout = '2s'; (commented out must not count!)
SET statement_timeout = '30s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);

-- +goose Down
SET lock_timeout = '2s';
`,
			},
			wantCheckMatch: "check1_migration_timeouts",
		},
		{
			name: "invalid_missing_statement_timeout_in_up_section",
			files: map[string]string{
				"platform/001_no_stmt_timeout.sql": `-- +goose Up
SET lock_timeout = '2s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);
`,
			},
			wantCheckMatch: "check1_migration_timeouts",
		},
		{
			name: "invalid_tenant_table_missing_force_rls",
			files: map[string]string{
				"platform/001_no_force_rls.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bill_wallets (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL,
    balance BIGINT NOT NULL DEFAULT 0
);

ALTER TABLE bill_wallets ENABLE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check1_tenant_force_rls",
		},
		{
			name: "invalid_audit_grant_update",
			files: map[string]string{
				"platform/001_bad_audit_update.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

GRANT SELECT, INSERT, UPDATE ON audit_team_events TO role_app_tenant;
`,
			},
			wantCheckMatch: "check1_immutable_audit_grants",
		},
		{
			name: "invalid_audit_grant_delete_inside_do_block",
			files: map[string]string{
				"platform/001_bad_audit_delete.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    GRANT DELETE ON TABLE public.audit_staff_events TO role_worker;
END
$$;
`,
			},
			wantCheckMatch: "check1_immutable_audit_grants",
		},
		{
			name: "invalid_audit_grant_truncate_or_all",
			files: map[string]string{
				"platform/001_bad_audit_all.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

GRANT ALL PRIVILEGES ON audit_security_events TO role_migrator;
`,
			},
			wantCheckMatch: "check1_immutable_audit_grants",
		},
		{
			name: "invalid_wildcard_to_jsonb_old_in_migration_trigger",
			files: map[string]string{
				"001_bad_trigger.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE FUNCTION bad_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM to_jsonb(OLD.*);
    RETURN NEW;
END
$$;
`,
			},
			wantCheckMatch: "check3_no_wildcard_row_json",
		},
		{
			name: "valid_same_domain_foreign_keys_in_create_and_alter_table",
			files: map[string]string{
				"001_iam_same_domain_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE iam_users (
    id UUID PRIMARY KEY
);

CREATE TABLE iam_teams (
    id UUID PRIMARY KEY,
    created_by UUID NOT NULL REFERENCES iam_users(id)
);

CREATE TABLE iam_team_members (
    team_id UUID NOT NULL,
    user_id UUID NOT NULL,
    PRIMARY KEY (team_id, user_id),
    CONSTRAINT fk_member_team FOREIGN KEY (team_id) REFERENCES iam_teams(id)
);

ALTER TABLE iam_team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_team_members FORCE ROW LEVEL SECURITY;
ALTER TABLE iam_team_members ADD CONSTRAINT fk_member_user FOREIGN KEY (user_id) REFERENCES iam_users(id);
`,
			},
		},
		{
			name: "invalid_cross_domain_fk_bill_referencing_iam_in_create_table",
			files: map[string]string{
				"001_bad_bill_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bill_subscriptions (
    team_id UUID PRIMARY KEY REFERENCES iam_teams(id),
    plan_code TEXT NOT NULL DEFAULT 'free'
);

ALTER TABLE bill_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE bill_subscriptions FORCE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check4_cross_domain_fk",
		},
		{
			name: "invalid_cross_domain_fk_agt_referencing_iam_in_table_constraint",
			files: map[string]string{
				"001_bad_agt_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE agt_sessions (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    FOREIGN KEY (actor_id) REFERENCES iam_users(id)
);

ALTER TABLE agt_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agt_sessions FORCE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check4_cross_domain_fk",
		},
		{
			name: "invalid_cross_domain_fk_in_alter_table",
			files: map[string]string{
				"001_bad_alter_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bill_invoices (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);

ALTER TABLE bill_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE bill_invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE bill_invoices ADD CONSTRAINT fk_bill_team FOREIGN KEY (team_id) REFERENCES iam_teams(id);
`,
			},
			wantCheckMatch: "check4_cross_domain_fk",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			migDir := t.TempDir()
			writeFileMap(t, migDir, tc.files)

			got, err := LintMigrations(migDir)
			if err != nil {
				t.Fatalf("LintMigrations unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestLintDomainsCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		files          map[string]string
		wantCheckMatch string
	}{
		{
			name: "valid_queries_with_ctes_upsert_for_update_and_explicit_pg18_returning",
			files: map[string]string{
				"_template/internal/store/queries/sample.sql": `-- _template is skipped for prefix boundary check
SELECT id FROM arbitrary_template_table WHERE team_id = $1;
`,
				"billing/internal/store/queries/subscriptions.sql": `-- name: UpsertSubscription :one
WITH
  prior_sub AS (
    SELECT id, plan_code
    FROM bill_subscriptions
    WHERE team_id = $1
    FOR UPDATE
  ),
  inbox_dedup AS MATERIALIZED (
    INSERT INTO event_inbox (consumer_name, event_id)
    VALUES ('billing.sub', $2)
    ON CONFLICT (consumer_name, event_id) DO NOTHING
    RETURNING event_id
  )
INSERT INTO bill_subscriptions (id, team_id, plan_code)
VALUES ($3, $1, $4)
ON CONFLICT (team_id) DO UPDATE SET plan_code = EXCLUDED.plan_code
RETURNING OLD.plan_code AS old_plan, NEW.plan_code AS new_plan;

-- name: ListInvoices :many
SELECT i.id, EXTRACT(EPOCH FROM i.created_at) AS ts
FROM bill_invoices i
JOIN bill_invoice_lines l ON l.invoice_id = i.id
WHERE i.team_id = $1
  AND i.status IS DISTINCT FROM $2
  AND i.id = ANY(SELECT * FROM unnest($3::uuid[]));
`,
				"webhook/internal/store/queries/endpoints.sql":        `DELETE FROM wh_endpoints WHERE team_id = $1 AND id = $2;`,
				"notifications/internal/store/queries/deliveries.sql": `UPDATE notif_deliveries SET status = 'sent' WHERE team_id = $1 AND id = $2;`,
			},
		},
		{
			name: "invalid_cross_domain_select_from",
			files: map[string]string{
				"iam/internal/store/queries/bad.sql": `SELECT id FROM bill_subscriptions WHERE team_id = $1;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_join",
			files: map[string]string{
				"bot/internal/store/queries/bad_join.sql": `SELECT b.id FROM bot_agents b JOIN iam_users u ON u.id = b.created_by;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_insert_into",
			files: map[string]string{
				"llm/internal/store/queries/bad_insert.sql": `INSERT INTO audit_team_events (id, team_id) VALUES ($1, $2);`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_update_inside_cte",
			files: map[string]string{
				"iam/internal/store/queries/bad_cte.sql": `WITH mutated AS (
    UPDATE wh_endpoints SET active = false WHERE team_id = $1 RETURNING id
)
SELECT id FROM mutated;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_delete",
			files: map[string]string{
				"analytics/internal/store/queries/bad_del.sql": `DELETE FROM iam_sessions WHERE user_id = $1;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_row_to_json_new_in_domain_query",
			files: map[string]string{
				"iam/internal/store/queries/bad_returning.sql": `UPDATE iam_teams SET slug = $2 WHERE id = $1 RETURNING row_to_json(NEW);`,
			},
			wantCheckMatch: "check3_no_wildcard_row_json",
		},
		{
			name: "invalid_to_jsonb_old_in_domain_query",
			files: map[string]string{
				"audit/internal/store/queries/bad_old.sql": `DELETE FROM audit_export_jobs WHERE export_id = $1 RETURNING to_jsonb(OLD);`,
			},
			wantCheckMatch: "check3_no_wildcard_row_json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			domDir := t.TempDir()
			writeFileMap(t, domDir, tc.files)

			got, err := LintDomains(domDir)
			if err != nil {
				t.Fatalf("LintDomains unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestLiveRepositoryMigrationsAndQueries(t *testing.T) {
	t.Parallel()

	for _, migPath := range []string{
		filepath.Join("..", "..", "db", "migrations"),
		filepath.Join("..", "..", "ee", "db", "migrations"),
	} {
		if _, err := os.Stat(migPath); err == nil {
			violations, lintErr := LintMigrations(migPath)
			if lintErr != nil {
				t.Fatalf("LintMigrations on %s failed: %v", migPath, lintErr)
			}
			if len(violations) > 0 {
				t.Fatalf("live migrations (%s) failed lint: %v", migPath, violations)
			}
		}
	}

	for _, domPath := range []string{
		filepath.Join("..", "..", "domains"),
		filepath.Join("..", "..", "ee", "domains"),
	} {
		if _, err := os.Stat(domPath); err == nil {
			violations, lintErr := LintDomains(domPath)
			if lintErr != nil {
				t.Fatalf("LintDomains on %s failed: %v", domPath, lintErr)
			}
			if len(violations) > 0 {
				t.Fatalf("live domain queries (%s) failed lint: %v", domPath, violations)
			}
		}
	}
}

func writeFileMap(t *testing.T, baseDir string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(baseDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
}

func assertViolationMatch(t *testing.T, got []Violation, wantSubstr string) {
	t.Helper()
	if wantSubstr == "" {
		if len(got) > 0 {
			t.Fatalf("expected 0 violations, got %v", got)
		}
		return
	}
	for _, v := range got {
		if strings.Contains(v.Check, wantSubstr) {
			return
		}
	}
	t.Fatalf("expected violation matching %q, got %v", wantSubstr, got)
}
