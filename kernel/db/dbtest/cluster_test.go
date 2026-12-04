package dbtest_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

func TestDefaultRoleSpecsAndAssertSQLState(t *testing.T) {
	t.Parallel()

	specs := dbtest.DefaultRoleSpecs()
	if len(specs) != 6 {
		t.Fatalf("DefaultRoleSpecs() len = %d, want 6", len(specs))
	}
	byName := make(map[string]dbtest.RoleSpec, len(specs))
	for _, spec := range specs {
		if !spec.NoSuperuser || !spec.NoBypassRLS || !spec.NoCreateDB || !spec.NoCreateRole {
			t.Fatalf("role %s must enforce least-privilege flags: %+v", spec.Name, spec)
		}
		byName[spec.Name] = spec
	}
	if byName[dbtest.RoleSystemRO].Login {
		t.Fatal("role_system_ro must be NOLOGIN")
	}
	if !byName[dbtest.RoleMigrator].DatabaseCreate || !byName[dbtest.RoleMigrator].SchemaPublicAll {
		t.Fatalf("role_migrator missing CREATE/SCHEMA ALL grants: %+v", byName[dbtest.RoleMigrator])
	}
	workerGrants := byName[dbtest.RoleWorker].GrantMemberships
	if len(workerGrants) != 1 || workerGrants[0].Role != dbtest.RoleSystemRO || !workerGrants[0].InheritFalse {
		t.Fatalf("role_worker grants = %+v, want role_system_ro WITH INHERIT FALSE", workerGrants)
	}

	wrapped := fmt.Errorf("wrap: %w", &pgconn.PgError{Code: pgerrcode.InsufficientPrivilege, Message: "permission denied"})
	dbtest.AssertSQLState(t, wrapped, pgerrcode.InsufficientPrivilege)
}

func TestStartTemplatePostgresClonesAndEnforcesLeastPrivilegeRoles(t *testing.T) {
	t.Parallel()
	dbtest.RequirePostgres(t)

	cluster, err := dbtest.StartTemplatePostgres(t.Context(), dbtest.ClusterSpec{
		Migrate: func(ctx context.Context, cfg db.MigrateConfig) error {
			conn, err := pgx.Connect(ctx, cfg.DSN.ExposeSecret())
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close(ctx) }()
			_, err = conn.Exec(ctx, `
				CREATE TABLE public.template_items (id integer PRIMARY KEY, label text NOT NULL);
				GRANT SELECT, INSERT ON TABLE public.template_items TO role_app_tenant, role_admin_rw, role_worker;
				GRANT SELECT ON TABLE public.template_items TO role_admin_ro, role_system_ro;
			`)
			return err
		},
	})
	if err != nil {
		t.Fatalf("StartTemplatePostgres: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := cluster.Close(context.WithoutCancel(t.Context())); closeErr != nil {
			t.Errorf("cluster.Close: %v", closeErr)
		}
	})

	dbA := cluster.NewDatabase(t)
	dbB := cluster.NewDatabase(t)
	if dbA.Name == dbB.Name {
		t.Fatalf("expected distinct cloned database names, both got %q", dbA.Name)
	}

	poolsA := dbA.OpenRolePools(t)
	poolsB := dbB.OpenRolePools(t)
	migA := dbA.OpenMigrator(t)
	if migA == nil {
		t.Fatal("OpenMigrator returned nil")
	}

	if _, err := poolsA.App.RawPool().Exec(t.Context(), `INSERT INTO public.template_items (id, label) VALUES (1, 'only-in-a')`); err != nil {
		t.Fatalf("insert into dbA: %v", err)
	}

	var countB int
	if err := poolsB.AdminRO.RawPool().QueryRow(t.Context(), `SELECT count(*) FROM public.template_items`).Scan(&countB); err != nil {
		t.Fatalf("query dbB: %v", err)
	}
	if countB != 0 {
		t.Fatalf("dbB saw %d rows from dbA, want 0 (full DB isolation)", countB)
	}

	// Verify role_worker can SET LOCAL ROLE role_system_ro inside WithinSystemRead.
	if err := poolsA.Worker.WithinSystemRead(t.Context(), func(context.Context, db.GlobalReader) error {
		return nil
	}); err != nil {
		t.Fatalf("WithinSystemRead on role_worker failed: %v", err)
	}
}
