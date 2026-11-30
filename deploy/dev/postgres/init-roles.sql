-- Local & CI PostgreSQL 18 initialization:
-- Creates the unified primary OLTP database (memoh), optional analytics database (memoh_analytics),
-- and strictly non-superuser, ZERO-BYPASSRLS runtime roles.

CREATE DATABASE memoh;
CREATE DATABASE memoh_analytics;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_migrator') THEN
        CREATE ROLE role_migrator LOGIN PASSWORD 'migrator_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_app_tenant') THEN
        CREATE ROLE role_app_tenant LOGIN PASSWORD 'app_tenant_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
        CREATE ROLE role_admin_ro LOGIN PASSWORD 'admin_ro_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_system_ro') THEN
        CREATE ROLE role_system_ro NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_worker') THEN
        CREATE ROLE role_worker LOGIN PASSWORD 'worker_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_analytics_worker') THEN
        CREATE ROLE role_analytics_worker LOGIN PASSWORD 'analytics_worker_dev' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

GRANT role_system_ro TO role_worker;

\connect memoh
GRANT ALL ON SCHEMA public TO role_migrator;
GRANT USAGE ON SCHEMA public TO role_app_tenant, role_admin_ro, role_system_ro, role_worker;

\connect memoh_analytics
GRANT ALL ON SCHEMA public TO role_migrator;
GRANT USAGE ON SCHEMA public TO role_app_tenant, role_admin_ro, role_analytics_worker;
