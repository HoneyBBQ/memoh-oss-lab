## Summary

<!-- Briefly describe what changed and why. Link related issues (e.g. Closes #123). -->

## Verification

<!-- List the commands run locally and their results. -->

- [ ] Unit, boundary policy, and race-enabled tests pass (`GOWORK=off go test -race -count=1 ./...`)
- [ ] Linters and migration checks pass (`golangci-lint`, `migrationlint`)
- [ ] Generated artifacts are up to date (Protobuf, Web SDK, sqlc, config JSON schemas, email templates)

## Checklist

- [ ] Database migrations follow forward-only conventions, avoid cross-domain foreign keys, and enforce `ENABLE` + `FORCE ROW LEVEL SECURITY` on tenant tables (if applicable)
- [ ] New configuration keys have safe fail-closed defaults and strict `Validate()` coverage (if applicable)
- [ ] Documentation under `docs/` is updated in English for any behavior or configuration change (if applicable)
- [ ] Commit messages follow Conventional Commits
