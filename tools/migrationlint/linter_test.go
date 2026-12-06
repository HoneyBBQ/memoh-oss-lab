package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllowedTablePrefixMapping(t *testing.T) {
	t.Parallel()
	cfg := defaultConfig(t)

	want := map[string]string{
		"iam":           "iam_",
		"audit":         "audit_",
		"subscriptions": "subscriptions_",
		"llm":           "llm_",
		"webhook":       "wh_",
		"notifications": "notif_",
		"analytics":     "analytics_",
		"bot":           "bot_",
		"conversation":  "conversation_",
	}
	for domain, prefix := range want {
		if got := cfg.domain(domain).Prefix; got != prefix {
			t.Errorf("domain(%q).Prefix = %q, want %q", domain, got, prefix)
		}
	}
}

func TestLintMigrationsCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		files          map[string]string
		wantCheckMatch string
		config         string
	}{
		{
			name: "valid_tenant_rls_exempt_sys_tables_and_append_only_audit_grants",
			files: map[string]string{
				"platform/20261201000001_init.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sys_domain_events (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);

CREATE TABLE sys_event_inbox (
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
				"product/20261201000001_create_bots.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE bot_agents (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);
`,
				"product/20261201000002_rls_bots.sql": `-- +goose Up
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
				"platform/20261201000001_bad_timeout.sql": `-- +goose Up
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
				"platform/20261201000001_no_stmt_timeout.sql": `-- +goose Up
SET lock_timeout = '2s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);
`,
			},
			wantCheckMatch: "check1_migration_timeouts",
		},
		{
			name: "invalid_tenant_table_missing_force_rls",
			files: map[string]string{
				"platform/20261201000001_no_force_rls.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sub_wallets (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL,
    balance BIGINT NOT NULL DEFAULT 0
);

ALTER TABLE sub_wallets ENABLE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check1_tenant_force_rls",
		},
		{
			name: "valid_user_scoped_table_with_optional_scope_team_id_uuid",
			files: map[string]string{
				"platform/20261201000001_user_inbox.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE notif_inbox_items (
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    id UUID NOT NULL,
    recipient_user_id UUID NOT NULL,
    scope_team_id UUID,
    PRIMARY KEY (created_at, id)
);
`,
			},
		},
		{
			name: "invalid_audit_grant_update",
			files: map[string]string{
				"platform/20261201000001_bad_audit_update.sql": `-- +goose Up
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
				"platform/20261201000001_bad_audit_delete.sql": `-- +goose Up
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
				"platform/20261201000001_bad_audit_all.sql": `-- +goose Up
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
				"20261201000001_bad_trigger.sql": `-- +goose Up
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
				"20261201000001_iam_same_domain_fk.sql": `-- +goose Up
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
			name: "invalid_cross_domain_fk_sub_referencing_iam_in_create_table",
			files: map[string]string{
				"20261201000001_bad_sub_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sub_subscriptions (
    team_id UUID PRIMARY KEY REFERENCES iam_teams(id),
    plan_code TEXT NOT NULL DEFAULT 'free'
);

ALTER TABLE sub_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sub_subscriptions FORCE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check4_cross_domain_fk",
		},
		{
			name: "invalid_cross_domain_fk_agt_referencing_iam_in_table_constraint",
			files: map[string]string{
				"20261201000001_bad_agt_fk.sql": `-- +goose Up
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
				"20261201000001_bad_alter_fk.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sub_invoices (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL
);

ALTER TABLE sub_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE sub_invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE sub_invoices ADD CONSTRAINT fk_sub_team FOREIGN KEY (team_id) REFERENCES iam_teams(id);
`,
			},
			wantCheckMatch: "check4_cross_domain_fk",
		},
		{
			name:   "valid_extension_main_schema_qualified_tenant_table",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_extension_subscriptions.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE SCHEMA IF NOT EXISTS extension;

CREATE TABLE extension.sub_subscriptions (
    team_id UUID PRIMARY KEY,
    plan_code TEXT NOT NULL DEFAULT 'free'
);

ALTER TABLE extension.sub_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE extension.sub_subscriptions FORCE ROW LEVEL SECURITY;
`,
			},
		},
		{
			name:   "invalid_extension_main_unqualified_public_table",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_unqualified_bill.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sub_subscriptions (
    team_id UUID PRIMARY KEY
);

ALTER TABLE sub_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sub_subscriptions FORCE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name: "invalid_oss_migration_creating_extension_schema_object",
			files: map[string]string{
				"20261201000001_oss_extension_leak.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE extension.sub_subscriptions (
    team_id UUID PRIMARY KEY
);

ALTER TABLE extension.sub_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE extension.sub_subscriptions FORCE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name: "valid_migration_filename_post_2029",
			files: map[string]string{
				"20301201000001_post_2029.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);
`,
			},
		},
		{
			name: "invalid_migration_filename_typo_year_2199",
			files: map[string]string{
				"21991201000001_future_typo.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);
`,
			},
			wantCheckMatch: "check1_migration_filename",
		},
		{
			name: "invalid_migration_filename_year_2019",
			files: map[string]string{
				"20191201000001_old_year.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';
CREATE TABLE iam_users (id UUID PRIMARY KEY);
`,
			},
			wantCheckMatch: "check1_migration_filename",
		},
		{
			name: "valid_no_transaction_concurrent_index_with_if_not_exists_and_drop_prefix",
			files: map[string]string{
				"20261202000001_concurrent_indexes.sql": `-- +goose NO TRANSACTION
-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '5min';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_iam_users_created_at ON iam_users (created_at);

DROP INDEX CONCURRENTLY IF EXISTS uq_iam_users_handle;
CREATE UNIQUE INDEX CONCURRENTLY uq_iam_users_handle ON iam_users (handle);
`,
			},
		},
		{
			name: "invalid_no_transaction_concurrent_index_missing_idempotency_guard",
			files: map[string]string{
				"20261202000002_bad_concurrent_idx.sql": `-- +goose NO TRANSACTION
-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '5min';

CREATE UNIQUE INDEX CONCURRENTLY uq_iam_users_unsafe ON iam_users (email);
`,
			},
			wantCheckMatch: "check6_concurrent_index_idempotency",
		},
		{
			name: "invalid_concurrent_index_without_goose_no_transaction",
			files: map[string]string{
				"20261202000003_missing_no_tx.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '5min';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_iam_users_bad_tx ON iam_users (created_at);
`,
			},
			wantCheckMatch: "check6_concurrent_index_idempotency",
		},
		{
			name: "invalid_domain_migration_creates_policy_on_sys_domain_events",
			files: map[string]string{
				"20261201000007_iam_erasure.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    CREATE POLICY sys_domain_events_user_erasure ON sys_domain_events FOR INSERT TO role_app_tenant
        WITH CHECK (source = 'memoh.platform.iam');
END
$$;
`,
			},
			wantCheckMatch: "check7_kernel_table_ownership",
		},
		{
			name: "invalid_domain_migration_alters_or_grants_kernel_table",
			files: map[string]string{
				"20261201000008_bad_sys_grant.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

GRANT SELECT ON public.sys_event_inbox TO role_app_tenant;
`,
			},
			wantCheckMatch: "check7_kernel_table_ownership",
		},
		{
			name: "valid_sys_core_kernel_ownership",
			files: map[string]string{
				"main/20261201000001_sys_core.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE sys_domain_events (id UUID PRIMARY KEY, team_id UUID NOT NULL);
ALTER TABLE sys_domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE sys_domain_events FORCE ROW LEVEL SECURITY;
CREATE POLICY sys_domain_events_global_insert ON sys_domain_events FOR INSERT WITH CHECK (true);
GRANT SELECT, INSERT ON sys_domain_events TO role_app_tenant;

CREATE TABLE sys_event_inbox (consumer_name TEXT NOT NULL, event_id UUID NOT NULL, PRIMARY KEY (consumer_name, event_id));
GRANT SELECT, INSERT ON sys_event_inbox TO role_worker;
`,
			},
		},
		{
			name:   "invalid_cloud_migration_function_body_references_public_iam_table",
			config: `{"migrationSchemas":{"main":"cloud"}}`,
			files: map[string]string{
				"main/20261201000003_bad_cloud_fn.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE FUNCTION cloud.bill_bad_lookup(p_team_id uuid) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    RETURN EXISTS (SELECT 1 FROM public.iam_team_members m WHERE m.team_id = p_team_id);
END;
$$;
`,
			},
			wantCheckMatch: "check8_cross_domain_sql_reference",
		},
		{
			name:   "invalid_cloud_migration_references_public_notif_and_iam_tables",
			config: `{"migrationSchemas":{"main":"cloud"}}`,
			files: map[string]string{
				"main/20261201000004_bad_cloud_notif.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    PERFORM 1 FROM public.notif_inbox_items LIMIT 1;
    PERFORM 1 FROM iam_users LIMIT 1;
END;
$$;
`,
			},
			wantCheckMatch: "check8_cross_domain_sql_reference",
		},
		{
			name:   "invalid_cloud_migration_references_wh_table",
			config: `{"migrationSchemas":{"main":"cloud"}}`,
			files: map[string]string{
				"main/20261201000005_bad_cloud_wh.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    PERFORM 1 FROM wh_endpoints LIMIT 1;
END;
$$;
`,
			},
			wantCheckMatch: "check8_cross_domain_sql_reference",
		},
		{
			name: "invalid_alter_table_add_column_team_id_missing_force_rls",
			files: map[string]string{
				"platform/20261201000001_create_items.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE iam_items (
    id UUID PRIMARY KEY
);
`,
				"platform/20261201000002_add_team_id.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

ALTER TABLE iam_items ADD COLUMN team_id UUID NOT NULL;
ALTER TABLE iam_items ENABLE ROW LEVEL SECURITY;
`,
			},
			wantCheckMatch: "check1_tenant_force_rls",
		},
		{
			name: "valid_alter_table_add_column_team_id_with_force_rls",
			files: map[string]string{
				"platform/20261201000001_create_items.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE TABLE iam_items (
    id UUID PRIMARY KEY
);
`,
				"platform/20261201000002_add_team_id.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

ALTER TABLE iam_items ADD COLUMN IF NOT EXISTS team_id UUID NOT NULL;
ALTER TABLE iam_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE iam_items FORCE ROW LEVEL SECURITY;
`,
			},
		},
		{
			name: "invalid_grant_all_on_all_tables_in_schema",
			files: map[string]string{
				"platform/20261201000001_bad_grant_all_tables.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO role_app_tenant;
`,
			},
			wantCheckMatch: "check1_immutable_audit_grants",
		},
		{
			name: "invalid_grant_update_on_all_tables_in_schema_kernel_ownership",
			files: map[string]string{
				"platform/20261201000002_bad_grant_update_all_tables.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    GRANT UPDATE ON ALL TABLES IN SCHEMA public TO role_app_tenant;
END
$$;
`,
			},
			wantCheckMatch: "check7_kernel_table_ownership",
		},
		{
			name: "valid_grant_select_on_all_tables_in_schema",
			files: map[string]string{
				"platform/20261201000003_readonly_grant.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

GRANT SELECT ON ALL TABLES IN SCHEMA public TO role_readonly;
`,
			},
		},
		{
			name:   "invalid_extension_migration_unqualified_view",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_bad_view.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE OR REPLACE VIEW sub_active_view AS SELECT 1;
`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_extension_migration_unqualified_function",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_bad_fn.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE OR REPLACE FUNCTION sub_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RETURN NEW;
END;
$$;
`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_extension_migration_unqualified_alter_table",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_bad_alter.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

ALTER TABLE sub_subscriptions ADD COLUMN note TEXT;
`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "valid_extension_migration_qualified_view_function_alter_table",
			config: `{"migrationSchemas":{"main":"extension"}}`,
			files: map[string]string{
				"main/20261201000001_good_objects.sql": `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

CREATE SCHEMA IF NOT EXISTS extension;
CREATE TABLE extension.sub_subscriptions (id UUID PRIMARY KEY);
ALTER TABLE extension.sub_subscriptions ADD COLUMN note TEXT;
CREATE OR REPLACE VIEW extension.sub_active_view AS SELECT id FROM extension.sub_subscriptions;
CREATE OR REPLACE FUNCTION extension.sub_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RETURN NEW;
END;
$$;
`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			migDir := t.TempDir()
			writeFileMap(t, migDir, tc.files)

			got, err := LintMigrations(migDir, fixtureConfig(t, tc.config))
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
		config         string
	}{
		{
			name:   "valid_queries_with_ctes_upsert_for_update_and_explicit_pg18_returning",
			config: `{"domains":{"subscriptions":{"prefix":"sub_"}}}`,
			files: map[string]string{
				"_template/internal/store/queries/sample.sql": `-- _template is skipped for prefix boundary check
SELECT id FROM arbitrary_template_table WHERE team_id = $1;
`,
				"subscriptions/internal/store/queries/subscriptions.sql": `-- name: UpsertSubscription :one
WITH
  prior_sub AS (
    SELECT id, plan_code
    FROM sub_subscriptions
    WHERE team_id = $1
    FOR UPDATE
  ),
  inbox_dedup AS MATERIALIZED (
    INSERT INTO sys_event_inbox (consumer_name, event_id)
    VALUES ('subscriptions.sub', $2)
    ON CONFLICT (consumer_name, event_id) DO NOTHING
    RETURNING event_id
  )
INSERT INTO sub_subscriptions (id, team_id, plan_code)
VALUES ($3, $1, $4)
ON CONFLICT (team_id) DO UPDATE SET plan_code = EXCLUDED.plan_code
RETURNING OLD.plan_code AS old_plan, NEW.plan_code AS new_plan;

-- name: ListInvoices :many
SELECT i.id, EXTRACT(EPOCH FROM i.created_at) AS ts
FROM sub_invoices i
JOIN sub_invoice_lines l ON l.invoice_id = i.id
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
				"iam/internal/store/queries/bad.sql": `SELECT id FROM sub_subscriptions WHERE team_id = $1;`,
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
		{
			name: "invalid_oss_domain_referencing_extension_schema",
			files: map[string]string{
				"iam/internal/store/queries/bad_extension_ref.sql": `SELECT team_id FROM extension.sub_subscriptions WHERE team_id = $1;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "valid_extension_domain_qualifies_own_tables",
			config: `{"domains":{"subscriptions":{"schema":"extension","prefix":"sub_"}}}`,
			files: map[string]string{
				"subscriptions/internal/store/queries/qualified.sql": `SELECT id FROM extension.sub_subscriptions;`,
			},
		},
		{
			name:   "invalid_extension_domain_uses_default_schema",
			config: `{"domains":{"subscriptions":{"schema":"extension","prefix":"sub_"}}}`,
			files: map[string]string{
				"subscriptions/internal/store/queries/unqualified.sql": `SELECT id FROM sub_subscriptions;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name: "invalid_cross_domain_implicit_comma_join",
			files: map[string]string{
				"iam/internal/store/queries/bad_comma.sql": `SELECT u.id FROM iam_users u, notif_deliveries d WHERE u.id = d.user_id;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_implicit_comma_join_after_subquery",
			files: map[string]string{
				"iam/internal/store/queries/bad_comma_sub.sql": `SELECT s.id FROM (SELECT id FROM iam_users) s, wh_endpoints w WHERE s.id = w.team_id;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_cte_prefixed_update",
			files: map[string]string{
				"iam/internal/store/queries/bad_cte_update.sql": `WITH cte AS (
    SELECT id FROM iam_users WHERE id = $1
)
UPDATE notif_deliveries SET status = 'sent' WHERE user_id IN (SELECT id FROM cte);`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_cte_prefixed_delete",
			files: map[string]string{
				"iam/internal/store/queries/bad_cte_delete.sql": `WITH cte AS (
    SELECT id FROM iam_users WHERE id = $1
)
DELETE FROM notif_deliveries WHERE user_id IN (SELECT id FROM cte);`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_delete_using",
			files: map[string]string{
				"iam/internal/store/queries/bad_del_using.sql": `DELETE FROM iam_users u USING notif_deliveries d WHERE u.id = d.user_id;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_delete_using_comma_list",
			files: map[string]string{
				"iam/internal/store/queries/bad_del_using_list.sql": `DELETE FROM iam_users u USING iam_teams t, wh_endpoints w WHERE u.id = t.owner_id;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_truncate",
			files: map[string]string{
				"iam/internal/store/queries/bad_truncate.sql": `TRUNCATE TABLE iam_users, notif_deliveries CASCADE;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "invalid_cross_domain_lock_table",
			files: map[string]string{
				"iam/internal/store/queries/bad_lock.sql": `LOCK TABLE ONLY notif_deliveries IN ACCESS EXCLUSIVE MODE;`,
			},
			wantCheckMatch: "check2_cross_domain_table",
		},
		{
			name: "valid_join_using_and_same_domain_delete_using_and_cte_update",
			files: map[string]string{
				"iam/internal/store/queries/good_complex.sql": `WITH target AS (
    SELECT id FROM iam_users WHERE id = $1
)
UPDATE iam_users SET updated_at = now() WHERE id IN (SELECT id FROM target);

DELETE FROM iam_users u USING iam_teams t WHERE u.id = t.owner_id;

SELECT u.id
FROM iam_users u
JOIN iam_team_members m USING (user_id)
WHERE u.id = $1;`,
			},
		},
		{
			name:   "valid_cloud_mirror_domain_readonly_select_same_prefix_public",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_read.sql": `SELECT p.id, t.slug, COUNT(*) AS member_count
FROM cloud.iam_sso_providers p
JOIN public.iam_teams t ON t.id = p.team_id
WHERE p.team_id = $1
GROUP BY p.id, t.slug;`,
			},
		},
		{
			name:   "invalid_cloud_mirror_domain_wildcard_select_star",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_star.sql": `SELECT t.* FROM cloud.iam_sso_providers p JOIN public.iam_teams t ON t.id = p.team_id;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_cloud_mirror_domain_row_lock_for_update",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_lock.sql": `SELECT p.id, t.slug FROM cloud.iam_sso_providers p JOIN public.iam_teams t ON t.id = p.team_id FOR UPDATE;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_cloud_mirror_domain_row_lock_for_key_share",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_key_share.sql": `SELECT p.id, t.slug FROM cloud.iam_sso_providers p JOIN public.iam_teams t ON t.id = p.team_id FOR KEY SHARE;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_cloud_mirror_domain_dml_cte_on_public",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_dml_cte.sql": `WITH mutated AS (UPDATE public.iam_teams SET slug = 'x' RETURNING id) SELECT id FROM mutated;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_cloud_mirror_domain_insert_select_from_public",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_ins_sel.sql": `INSERT INTO cloud.iam_sso_providers (team_id) SELECT id FROM public.iam_teams;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
		{
			name:   "invalid_cloud_mirror_domain_cross_domain_public_table",
			config: `{"domains":{"iam":{"schema":"cloud","prefix":"iam_"}}}`,
			files: map[string]string{
				"iam/internal/store/queries/mirror_other_domain.sql": `SELECT d.id FROM cloud.iam_sso_providers p JOIN public.notif_deliveries d ON d.id = p.id;`,
			},
			wantCheckMatch: "check5_schema_isolation",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			domDir := t.TempDir()
			writeFileMap(t, domDir, tc.files)

			got, err := LintDomains(domDir, fixtureConfig(t, tc.config))
			if err != nil {
				t.Fatalf("LintDomains unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestLiveRepositoryMigrationsAndQueries(t *testing.T) {
	t.Parallel()

	violations, err := Lint(filepath.Join("..", "..", "db", "migrations"), filepath.Join("..", "..", "domains"), defaultConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	assertViolationMatch(t, violations, "")
}

func TestCheckReadOnlyQueryNoDML(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		querySQL       string
		wantCheckMatch string
	}{
		{
			name: "valid_readonly_get_list_find_count_select",
			querySQL: `-- name: GetUser :one
SELECT id FROM iam_users WHERE id = $1;

-- name: ListUsers :many
WITH active AS (
    SELECT id FROM iam_users WHERE status = 'ACTIVE'
)
SELECT id FROM active ORDER BY id LIMIT $1;

-- name: FindUserByEmail :one
SELECT id FROM iam_users WHERE email_normalized = $1;

-- name: CountUsers :one
SELECT count(*)::bigint FROM iam_users;
`,
		},
		{
			name: "valid_readonly_select_for_update_and_no_key_update",
			querySQL: `-- name: GetTeamForUpdate :one
SELECT id FROM iam_teams WHERE id = $1 FOR UPDATE;

-- name: FindSessionForNoKeyUpdate :one
SELECT id FROM iam_sessions WHERE id = $1 FOR NO KEY UPDATE SKIP LOCKED;
`,
		},
		{
			name: "valid_readonly_dml_keywords_in_comments_strings_and_idents",
			querySQL: `-- name: ListAuditActions :many
-- UPDATE iam_users SET status = 'X';
SELECT id, 'DELETE' AS verb, "insert", sqlc.arg(update), (update IS NOT NULL) AS has_update
FROM iam_users
WHERE note <> 'MERGE INTO iam_users';
`,
		},
		{
			name: "valid_lowercase_get_prefix_is_case_sensitive",
			querySQL: `-- name: getUserAndTouch :one
UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id;
`,
		},
		{
			name: "valid_non_readonly_prefix_with_dml",
			querySQL: `-- name: UpdateUser :one
UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id;

-- name: UpsertUser :one
INSERT INTO iam_users (id) VALUES ($1) ON CONFLICT (id) DO UPDATE SET updated_at = now() RETURNING id;

-- name: DeleteUser :execrows
DELETE FROM iam_users WHERE id = $1;
`,
		},
		{
			name: "valid_readonly_with_allow_dml_in_read_above_name",
			querySQL: `-- migrationlint:allow-dml-in-read legacy counter increment kept for compatibility
-- name: CountUsageBump :exec
UPDATE iam_users SET updated_at = now() WHERE id = $1;
`,
		},
		{
			name: "valid_readonly_with_allow_dml_in_read_below_name",
			querySQL: `-- name: FindOrCreateUser :one
-- migrationlint:allow-dml-in-read atomic upsert on first login
INSERT INTO iam_users (id) VALUES ($1) ON CONFLICT (id) DO NOTHING RETURNING id;
`,
		},
		{
			name: "invalid_get_query_with_top_level_update",
			querySQL: `-- name: GetAndTouchUser :one
UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_list_query_with_top_level_delete",
			querySQL: `-- name: ListAndConsumeTokens :many
DELETE FROM iam_sessions WHERE user_id = $1 RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_find_query_with_top_level_insert",
			querySQL: `-- name: FindOrCreateTeam :one
INSERT INTO iam_teams (id) VALUES ($1) RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_count_query_with_top_level_merge",
			querySQL: `-- name: CountAndSyncUsers :one
MERGE INTO iam_users AS t
USING (SELECT $1::uuid AS id) AS s
ON t.id = s.id
WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id);
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_get_query_with_cte_update",
			querySQL: `-- name: GetUserAndBump :one
WITH bumped AS (
    UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id
)
SELECT id FROM bumped;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_list_query_with_second_cte_insert",
			querySQL: `-- name: ListUsersWithAudit :many
WITH
    existing AS (SELECT id FROM iam_users WHERE id = $1),
    logged AS (INSERT INTO iam_auth_security_events (id) VALUES ($2) RETURNING id)
SELECT id FROM existing;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_find_query_with_not_materialized_cte_delete",
			querySQL: `-- name: FindConsumedSession :one
WITH popped AS NOT MATERIALIZED (
    DELETE FROM iam_sessions WHERE id = $1 RETURNING id
)
SELECT id FROM popped;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_count_query_with_cte_prefixed_update",
			querySQL: `-- name: CountUpdatedUsers :one
WITH target AS (
    SELECT id FROM iam_users WHERE id = $1
)
UPDATE iam_users SET updated_at = now() WHERE id IN (SELECT id FROM target) RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_readonly_dml_with_empty_whitelist_reason",
			querySQL: `-- migrationlint:allow-dml-in-read
-- name: CountUsageBump :exec
UPDATE iam_users SET updated_at = now() WHERE id = $1;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_readonly_dml_with_whitespace_only_whitelist_reason",
			querySQL: `-- migrationlint:allow-dml-in-read:   
-- name: GetUsageBump :one
UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
		{
			name: "invalid_readonly_dml_with_detached_whitelist_across_blank_line",
			querySQL: `-- migrationlint:allow-dml-in-read detached comment must not apply

-- name: GetUserMutating :one
UPDATE iam_users SET updated_at = now() WHERE id = $1 RETURNING id;
`,
			wantCheckMatch: "check_readonly_query_no_dml",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			domDir := t.TempDir()
			writeFileMap(t, domDir, map[string]string{
				"iam/internal/store/queries/perf.sql": tc.querySQL,
			})

			got, err := LintDomains(domDir, defaultConfig(t))
			if err != nil {
				t.Fatalf("LintDomains unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestCheckScannerNoOffset(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		querySQL       string
		wantCheckMatch string
	}{
		{
			name: "valid_keyset_cursor_pagination_without_offset",
			querySQL: `-- name: ListUsers :many
SELECT id, created_at
FROM iam_users
WHERE (created_at, id) < ($1, $2)
ORDER BY created_at DESC, id DESC
LIMIT $3;
`,
		},
		{
			name: "valid_offset_in_comments_strings_and_column_names",
			querySQL: `-- name: GetUserTimezone :one
-- Avoid OFFSET pagination in favor of keyset cursors.
SELECT id, tz_offset, u."offset", 'OFFSET 10' AS hint, sqlc.arg(offset)
FROM iam_users AS u
WHERE u.id = $1;
`,
		},
		{
			name: "valid_offset_with_allow_offset_reason",
			querySQL: `-- migrationlint:allow-offset low-frequency admin diagnostics screen requires page jumps
-- name: ListAdminDiagnostics :many
SELECT id FROM iam_users ORDER BY id LIMIT $1 OFFSET $2;
`,
		},
		{
			name: "invalid_select_with_limit_offset",
			querySQL: `-- name: ListUsersOffset :many
SELECT id FROM iam_users ORDER BY created_at DESC LIMIT $1 OFFSET $2;
`,
			wantCheckMatch: "check_scanner_no_offset",
		},
		{
			name: "invalid_select_with_sql_standard_offset_fetch",
			querySQL: `-- name: ListUsersFetch :many
SELECT id FROM iam_users ORDER BY id OFFSET $1 ROWS FETCH NEXT $2 ROWS ONLY;
`,
			wantCheckMatch: "check_scanner_no_offset",
		},
		{
			name: "invalid_offset_inside_cte",
			querySQL: `-- name: ListUsersCTEOffset :many
WITH page AS (
    SELECT id FROM iam_users ORDER BY id LIMIT 50 OFFSET 100
)
SELECT id FROM page;
`,
			wantCheckMatch: "check_scanner_no_offset",
		},
		{
			name: "invalid_offset_with_empty_whitelist_reason",
			querySQL: `-- migrationlint:allow-offset
-- name: ListUsersOffset :many
SELECT id FROM iam_users ORDER BY id LIMIT $1 OFFSET $2;
`,
			wantCheckMatch: "check_scanner_no_offset",
		},
		{
			name: "invalid_second_query_not_whitelisted_by_first",
			querySQL: `-- migrationlint:allow-offset approved admin screen
-- name: ListFirst :many
SELECT id FROM iam_users ORDER BY id LIMIT $1 OFFSET $2;
-- name: ListSecond :many
SELECT id FROM iam_users ORDER BY id LIMIT $1 OFFSET $2;
`,
			wantCheckMatch: "check_scanner_no_offset",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			domDir := t.TempDir()
			writeFileMap(t, domDir, map[string]string{
				"iam/internal/store/queries/pagination.sql": tc.querySQL,
			})

			got, err := LintDomains(domDir, defaultConfig(t))
			if err != nil {
				t.Fatalf("LintDomains unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestCheckRetentionDeleteBounded(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		querySQL       string
		wantCheckMatch string
	}{
		{
			name: "valid_purge_with_id_in_subquery_limit",
			querySQL: `-- name: PurgeExpiredSessions :execrows
DELETE FROM iam_sessions
WHERE id IN (
    SELECT id FROM iam_sessions
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);
`,
		},
		{
			name: "valid_purge_with_ctid_in_subquery_limit",
			querySQL: `-- name: PurgeExpiredChallenges :execrows
DELETE FROM iam_otp_challenges
WHERE ctid IN (
    SELECT ctid FROM iam_otp_challenges
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    LIMIT sqlc.arg(batch_limit)::int
);
`,
		},
		{
			name: "valid_delete_expired_with_cte_limit_and_using",
			querySQL: `-- name: DeleteExpiredSessions :many
WITH doomed AS (
    SELECT id
    FROM iam_sessions
    WHERE expires_at <= sqlc.arg(before)::timestamptz
    ORDER BY expires_at ASC, id ASC
    LIMIT sqlc.arg(max_rows)
    FOR UPDATE SKIP LOCKED
)
DELETE FROM iam_sessions AS s
USING doomed AS d
WHERE s.id = d.id
RETURNING s.id;
`,
		},
		{
			name: "valid_purge_with_fetch_first_rows_only",
			querySQL: `-- name: PurgeOldChallenges :execrows
DELETE FROM iam_otp_challenges
WHERE id IN (
    SELECT id FROM iam_otp_challenges
    WHERE created_at < $1
    FETCH FIRST $2 ROWS ONLY
);
`,
		},
		{
			name: "valid_purge_with_bounded_delete_inside_cte",
			querySQL: `-- name: PurgeExpiredAndReturn :many
WITH doomed AS (
    DELETE FROM iam_sessions
    WHERE id IN (
        SELECT id FROM iam_sessions
        WHERE expires_at <= $1
        LIMIT $2
    )
    RETURNING id
)
SELECT id FROM doomed;
`,
		},
		{
			name: "valid_single_row_equality_delete",
			querySQL: `-- name: DeleteSession :execrows
DELETE FROM iam_sessions
WHERE id = $1 AND team_id = $2;
`,
		},
		{
			name: "valid_single_row_key_equality_delete_with_time_guard",
			querySQL: `-- name: DeleteSessionIfExpired :execrows
DELETE FROM iam_sessions
WHERE id = $1 AND expires_at < $2;
`,
		},
		{
			name: "valid_user_equality_delete_with_range_guard",
			querySQL: `-- name: DeleteUserStaleSessions :execrows
DELETE FROM iam_sessions
WHERE user_id = sqlc.arg(user_id)::uuid
  AND (expires_at < sqlc.arg(before)::timestamptz OR revoked_at < sqlc.arg(before)::timestamptz);
`,
		},
		{
			name: "valid_team_equality_delete_with_range_guard",
			querySQL: `-- name: RemoveTeamExpiredInvites :execrows
DELETE FROM iam_team_invitations
WHERE team_id = $1 AND expires_at <= $2;
`,
		},
		{
			name: "valid_expire_update_is_not_delete",
			querySQL: `-- name: ExpireEmailOTPChallenges :exec
UPDATE iam_otp_challenges
SET expires_at = sqlc.arg(expired_at)
WHERE email_normalized = $1 AND expires_at > sqlc.arg(expired_at);
`,
		},
		{
			name: "valid_unbounded_delete_with_whitelist_reason",
			querySQL: `-- migrationlint:allow-unbounded-delete bounded config table holds fewer than 50 rows
-- name: PurgeOldConfigs :execrows
DELETE FROM iam_users WHERE updated_at < $1;
`,
		},
		{
			name: "invalid_purge_prefix_without_limit",
			querySQL: `-- name: PurgeExpiredSessions :execrows
DELETE FROM iam_sessions WHERE expires_at <= $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_expire_prefix_without_limit",
			querySQL: `-- name: ExpireOldSessions :execrows
DELETE FROM iam_sessions WHERE created_at < now() - INTERVAL '30 days';
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_prune_prefix_without_limit_even_with_team_id",
			querySQL: `-- name: PruneTeamSessions :execrows
DELETE FROM iam_sessions WHERE team_id = $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_cleanup_prefix_without_limit",
			querySQL: `-- name: CleanupPendingInvites :execrows
DELETE FROM iam_team_invitations WHERE status = 'EXPIRED';
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_delete_expired_prefix_without_limit",
			querySQL: `-- name: DeleteExpiredTokens :execrows
DELETE FROM iam_personal_access_tokens WHERE expires_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_delete_old_prefix_without_limit",
			querySQL: `-- name: DeleteOldTokens :execrows
DELETE FROM iam_personal_access_tokens WHERE created_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_delete_aged_prefix_without_limit",
			querySQL: `-- name: DeleteAgedTokens :execrows
DELETE FROM iam_personal_access_tokens WHERE created_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_delete_stale_prefix_without_limit",
			querySQL: `-- name: DeleteStaleTokens :execrows
DELETE FROM iam_personal_access_tokens WHERE last_used_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_non_retention_name_range_delete_without_limit",
			querySQL: `-- name: RemoveHistoricalSessions :execrows
DELETE FROM iam_sessions WHERE expires_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_non_retention_name_interval_delete_without_limit",
			querySQL: `-- name: RemoveOldChallenges :execrows
DELETE FROM iam_otp_challenges WHERE status = 'USED' AND created_at <= now() - INTERVAL '90 days';
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_range_delete_with_top_level_or_clause",
			querySQL: `-- name: RemoveSessionOrExpired :execrows
DELETE FROM iam_sessions WHERE id = $1 OR expires_at < $2;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_purge_with_limit_only_inside_exists",
			querySQL: `-- name: PurgeExpiredSessions :execrows
DELETE FROM iam_sessions AS s
WHERE s.expires_at < $1
  AND NOT EXISTS (
      SELECT 1 FROM iam_oauth_states AS o WHERE o.initiator_session_id = s.id LIMIT 1
  );
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_purge_with_limit_all",
			querySQL: `-- name: PurgeExpiredSessions :execrows
DELETE FROM iam_sessions
WHERE id IN (
    SELECT id FROM iam_sessions WHERE expires_at < $1 LIMIT ALL
);
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_cte_join_delete_without_limit",
			querySQL: `-- name: RemoveHistoricalSessions :execrows
WITH doomed AS (
    SELECT id FROM iam_sessions WHERE expires_at < $1
)
DELETE FROM iam_sessions AS s
USING doomed AS d
WHERE s.id = d.id;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "valid_purge_with_bounded_cte_referenced_via_in_and_any",
			querySQL: `-- name: PurgeExpiredSessionsFromCTE :execrows
WITH doomed AS (
    SELECT id FROM iam_sessions WHERE expires_at <= $1 LIMIT $2
)
DELETE FROM iam_sessions
WHERE id IN (SELECT id FROM doomed);

-- name: PurgeExpiredSessionsFromAnyCTE :execrows
WITH doomed AS (
    SELECT id FROM iam_sessions WHERE expires_at <= $1 LIMIT $2
)
DELETE FROM iam_sessions
WHERE id = ANY(ARRAY(SELECT id FROM doomed));
`,
		},
		{
			name: "invalid_bounded_config_cte_scalar_cutoff_does_not_bound_delete",
			querySQL: `WITH cfg AS (SELECT cutoff FROM settings LIMIT 1)
DELETE FROM events WHERE created_at < (SELECT cutoff FROM cfg);
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_bounded_cte_not_in_does_not_bound_delete",
			querySQL: `-- name: PurgeExpiredSessionsNotIn :execrows
WITH keep AS (SELECT id FROM iam_sessions LIMIT 10)
DELETE FROM iam_sessions WHERE expires_at < $1 AND id NOT IN (SELECT id FROM keep);
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
		{
			name: "invalid_unbounded_delete_with_empty_whitelist_reason",
			querySQL: `-- migrationlint:allow-unbounded-delete
-- name: PurgeExpiredSessions :execrows
DELETE FROM iam_sessions WHERE expires_at < $1;
`,
			wantCheckMatch: "check_retention_delete_bounded",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			domDir := t.TempDir()
			writeFileMap(t, domDir, map[string]string{
				"iam/internal/store/queries/retention.sql": tc.querySQL,
			})

			got, err := LintDomains(domDir, defaultConfig(t))
			if err != nil {
				t.Fatalf("LintDomains unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func TestCheckRLSInitPlan(t *testing.T) {
	t.Parallel()

	const migrationHeader = `-- +goose Up
SET lock_timeout = '2s';
SET statement_timeout = '30s';

`

	cases := []struct {
		name           string
		bodySQL        string
		wantCheckMatch string
	}{
		{
			name: "valid_top_level_scalar_initplan_and_case_when",
			bodySQL: `CREATE POLICY iam_items_select ON iam_items FOR SELECT
    USING (
        team_id = (
            SELECT CASE
                WHEN NULLIF(current_setting('app.team_id', true), '') IS NOT NULL
                    THEN NULLIF(current_setting('app.team_id', true), '')::uuid
                WHEN current_setting('app.global_tx', true) = 'on'
                    THEN '00000000-0000-0000-0000-000000000000'::uuid
                ELSE NULL::uuid
            END
        )
    );
CREATE POLICY iam_items_write ON iam_items FOR UPDATE
    USING (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid))
    WITH CHECK (team_id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid));
`,
		},
		{
			name: "valid_correlated_exists_with_inner_scalar_initplan",
			bodySQL: `CREATE POLICY iam_teams_read ON iam_teams FOR SELECT
    USING (
        id = (SELECT NULLIF(current_setting('app.team_id', true), '')::uuid)
        OR (
            (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid) IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM iam_team_members AS m
                WHERE m.team_id = iam_teams.id
                  AND m.user_id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
            )
        )
    );
`,
		},
		{
			name: "valid_nested_parens_and_from_subquery_with_inner_initplan",
			bodySQL: `CREATE POLICY iam_items_erasure ON iam_items FOR DELETE
    USING (
        email_normalized = (
            SELECT u.email_normalized
            FROM iam_users AS u
            WHERE u.id = (SELECT NULLIF(current_setting('app.actor_id', true), '')::uuid)
              AND u.email_normalized = (SELECT NULLIF(current_setting('app.iam_erasure_email', true), ''))
        )
        OR (SELECT (NULLIF(current_setting('app.team_id', true), '') IS NULL AND current_setting('app.global_tx', true) = 'on') OR NULLIF(current_setting('app.team_id', true), '') IS NOT NULL)
    );
`,
		},
		{
			name: "valid_dynamic_execute_format_initplan_with_escaped_quotes",
			bodySQL: `DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['iam_a', 'iam_b']
    LOOP
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (team_id = (SELECT NULLIF(current_setting(''app.team_id'', true), '''')::uuid)) WITH CHECK (team_id = (SELECT NULLIF(current_setting(''app.team_id'', true), '''')::uuid))',
            tbl || '_isolation', tbl
        );
        EXECUTE format(
            'CREATE POLICY %I ON %I FOR UPDATE USING ((SELECT (NULLIF(current_setting(''app.team_id'', true), '''') IS NULL AND current_setting(''app.global_tx'', true) = ''on'') OR NULLIF(current_setting(''app.team_id'', true), '''') IS NOT NULL))',
            tbl || '_update', tbl
        );
    END LOOP;
END
$$;
`,
		},
		{
			name: "valid_current_setting_in_plpgsql_function_and_policy_comments_or_strings",
			bodySQL: `CREATE FUNCTION iam_current_team() RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    previous_team TEXT := current_setting('app.team_id', true);
BEGIN
    RETURN previous_team;
END;
$$;

CREATE POLICY iam_items_note ON iam_items FOR SELECT
    -- bare current_setting('app.team_id', true) in comment must be ignored
    USING (note = 'current_setting(''app.team_id'', true)');
`,
		},
		{
			name: "valid_bare_current_setting_with_whitelist_above_policy",
			bodySQL: `-- migrationlint:allow-bare-current-setting intentional benchmark fixture
CREATE POLICY iam_items_legacy ON iam_items FOR SELECT
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
`,
		},
		{
			name: "valid_bare_current_setting_with_whitelist_above_execute_format_in_do",
			bodySQL: `DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['iam_a']
    LOOP
        -- migrationlint:allow-bare-current-setting intentional dynamic exception
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (team_id = NULLIF(current_setting(''app.team_id'', true), '''')::uuid)',
            tbl || '_isolation', tbl
        );
    END LOOP;
END
$$;
`,
		},
		{
			name: "invalid_bare_current_setting_in_using",
			bodySQL: `CREATE POLICY iam_items_bad_using ON iam_items FOR SELECT
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_with_check",
			bodySQL: `CREATE POLICY iam_items_bad_check ON iam_items FOR INSERT
    WITH CHECK (team_id = current_setting('app.team_id', true)::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_pg_catalog_current_setting",
			bodySQL: `CREATE POLICY iam_items_bad_catalog ON iam_items FOR SELECT
    USING (team_id = NULLIF(pg_catalog.current_setting('app.team_id', true), '')::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_inside_correlated_exists",
			bodySQL: `CREATE POLICY iam_teams_bad_exists ON iam_teams FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM iam_team_members AS m
            WHERE m.team_id = iam_teams.id
              AND m.user_id = NULLIF(current_setting('app.actor_id', true), '')::uuid
        )
    );
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_inside_from_subquery",
			bodySQL: `CREATE POLICY iam_items_bad_subquery ON iam_items FOR DELETE
    USING (
        email_normalized = (
            SELECT u.email_normalized
            FROM iam_users AS u
            WHERE u.id = NULLIF(current_setting('app.actor_id', true), '')::uuid
        )
    );
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_do_block_direct_create_policy",
			bodySQL: `DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        CREATE POLICY iam_items_bad_do ON iam_items FOR SELECT TO role_app_tenant
            USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
    END IF;
END
$$;
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_dynamic_execute_format",
			bodySQL: `DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['iam_a']
    LOOP
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (team_id = NULLIF(current_setting(''app.team_id'', true), '''')::uuid)',
            tbl || '_isolation', tbl
        );
    END LOOP;
END
$$;
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_dynamic_execute_format_exists",
			bodySQL: `DO $$
BEGIN
    EXECUTE format(
        'CREATE POLICY %I ON %I FOR SELECT USING (EXISTS (SELECT 1 FROM iam_team_members AS m WHERE m.user_id = current_setting(''app.actor_id'', true)::uuid))',
        'iam_teams_bad', 'iam_teams'
    );
END
$$;
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_dynamic_execute_concat",
			bodySQL: `DO $$
DECLARE
    tbl TEXT := 'iam_items';
BEGIN
    EXECUTE 'CREATE POLICY iam_dyn ON ' || tbl || ' USING (team_id = current_setting(''app.team_id'', true)::uuid)';
END
$$;
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_in_alter_policy",
			bodySQL: `ALTER POLICY iam_items_sel ON iam_items
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_bare_current_setting_with_empty_whitelist_reason",
			bodySQL: `-- migrationlint:allow-bare-current-setting
CREATE POLICY iam_items_no_reason ON iam_items FOR SELECT
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
		{
			name: "invalid_second_policy_after_whitelisted_policy_still_caught",
			bodySQL: `-- migrationlint:allow-bare-current-setting only policy A is exempt
CREATE POLICY iam_items_a ON iam_items FOR SELECT
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
CREATE POLICY iam_items_b ON iam_items FOR SELECT
    USING (team_id = NULLIF(current_setting('app.team_id', true), '')::uuid);
`,
			wantCheckMatch: "check_rls_initplan",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			migDir := t.TempDir()
			writeFileMap(t, migDir, map[string]string{
				"20261205000001_rls_initplan_test.sql": migrationHeader + tc.bodySQL,
			})

			got, err := LintMigrations(migDir, defaultConfig(t))
			if err != nil {
				t.Fatalf("LintMigrations unexpected error: %v", err)
			}
			assertViolationMatch(t, got, tc.wantCheckMatch)
		})
	}
}

func defaultConfig(t *testing.T) Config {
	t.Helper()
	return fixtureConfig(t, "")
}

func fixtureConfig(t *testing.T, content string) Config {
	t.Helper()
	filename := ""
	if content != "" {
		dir := t.TempDir()
		writeFileMap(t, dir, map[string]string{"config.json": content})
		filename = filepath.Join(dir, "config.json")
	}
	cfg, err := loadConfig(filename)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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

func assertViolationMatch(t *testing.T, got []Violation, wantCheck string) {
	t.Helper()
	if wantCheck == "" {
		if len(got) > 0 {
			t.Fatalf("expected 0 violations, got %v", got)
		}
		return
	}
	for _, v := range got {
		if v.Check == wantCheck {
			return
		}
	}
	t.Fatalf("expected violation matching %q, got %v", wantCheck, got)
}
