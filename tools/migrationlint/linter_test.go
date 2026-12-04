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
