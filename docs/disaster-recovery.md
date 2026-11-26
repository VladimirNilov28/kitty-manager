# Disaster recovery and clean deployment

Two independent mechanisms, for different failures.

| | Portable encrypted backup (`.kittybackup`) | PostgreSQL backup (`pg_dump`, Azure snapshots) |
| --- | --- | --- |
| Restores | the user's records into any vault | the entire deployment: users, sessions, vaults, ciphertext, metadata |
| Needs | the file and its backup password | the same infrastructure and schema version |
| Depends on the original server, vault id, Telegram id, DEK, biometric enrollment | no | yes (it *is* that state) |
| Made by | the user, in the app | the operator |
| Protects against | losing the server/subscription, replacing a deployment, incompatible versions, deletion | database loss, operator error |

PostgreSQL backups remain useful, but they are not the only supported recovery path. A database
backup holds only ciphertext: restoring it brings back records, but the user still needs the master
password (or the recovery key) to read them.

## Clean-deployment procedure

1. The user creates an encrypted backup (Settings > Backup & Restore) and stores the file and its
   password outside Azure and outside Telegram.
2. The old environment is gone or intentionally replaced.
3. Deploy Kitty Manager against an **empty** PostgreSQL database and apply the migrations (below).
4. The user opens the Mini App; Telegram authenticates; onboarding creates a **new vault** with a
   strong master password. DEK, wrapped key and write key are generated on the device and registered
   atomically; they are independent of the old ones.
5. Settings > Backup & Restore > Restore: pick the file, enter the backup password, check the preview,
   import.
6. Optionally set up a new recovery key; enroll biometrics again on the device.

None of this needs the original database, vault id, Telegram identity, DEK, write key, server,
biometric enrollment or any backend-held secret. A different Telegram account works equally.

### Automated verification

`tests/clean-deployment.test.ts` runs the whole sequence on **two** disposable PostgreSQL databases
(each created empty and migrated from scratch): create vault and records in database A, export the
encrypted backup, **drop database A**, create database B with another Telegram user and an independent
vault, restore, decrypt and compare every record, continue with signed update and delete, confirm that
the new vault shares no id or key with the old one and that restoring again is recognised as duplicate.
`tests/e2e/app-recovery-backup.e2e.ts` exercises the UI path between two Telegram accounts.

## Database initialisation

* One migration, `drizzle/0000_init.sql`, builds the complete schema from an empty database (the
  development migrations 0000 to 0003 were consolidated; there was never a deployed database, so no
  upgrade path is lost). Future schema changes are new numbered migrations on top of it.
* Reproduce: `bun run db:migrate` against an empty database, or `bun test tests/db-roles.test.ts`,
  which creates disposable roles and a database, migrates as the migrator and checks the result.
* Roles (verified by `tests/db-roles.test.ts` on PostgreSQL 17):
  * administrator: creates roles and the database; not used by the app;
  * migrator: owns the schema, runs `db:migrate`;
  * application: `CONNECT`, `USAGE` on schema `public` and `SELECT/INSERT/UPDATE/DELETE` on tables
    created by the migrator (`ALTER DEFAULT PRIVILEGES FOR ROLE <migrator> ... GRANT ... TO <app>`).
    It cannot create, alter, drop or truncate tables, disable triggers, create roles or schemas, or
    touch the migration bookkeeping. The complete app (vault, signed writes, recovery, import) runs
    as this role in the test.
* The application process never runs migrations. Run them from a separate privileged step. At
  startup it only reads the catalog: it refuses to start on a stale schema, and in production also on
  superuser/owner credentials (`docs/architecture.md`, Startup checks).
* A development database created before the migrations were consolidated (four old migrations
  recorded) cannot be upgraded: `bun run db:migrate` fails and the server refuses to start. Create a
  new empty database for it (or `docker compose down -v` yourself if its contents are disposable).
  Nothing in the project deletes databases for you; the tests use disposable `kitty_test_*` databases.
* Do not delete an existing database to test this; the tests create and drop their own.

## Real-device checklist (not covered by automated tests)

* iOS and Android Telegram: create a backup. Does the download start, where does the file go? If not,
  note the platform and use a browser.
* Pick a `.kittybackup` through the file chooser on each platform.
* Background the app during Argon2id (backup creation, import): the vault must lock and nothing be
  stored beyond what was reported.
* Large vaults (hundreds of records): time Argon2id on a low-end phone (64 MiB memory).
* Biometric re-enrollment after a clean restore.
