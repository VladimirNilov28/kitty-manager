# CI/CD

Two workflows in `.github/workflows/`. Nothing deploys automatically: the operator deploys by hand
(`docs/deployment.md`). **GitHub-to-Azure OIDC login has not been exercised yet** (no workflow has run;
the repository has not been pushed). The first manual run of the publish workflow is that test.

## `ci.yml` (push to main, pull requests, and `workflow_call`)

Permissions: `contents: read` only. No secrets, no Azure, no `id-token`. Concurrency cancels superseded
pull-request runs. It never uses `pull_request_target`, so code from forks runs without secrets and
GitHub holds fork runs for approval (repository setting).

| Job | Steps |
| --- | --- |
| `verify` (45 min) | checkout (no persisted credentials) → Bun 1.4.5 → `bun install --frozen-lockfile` → `bun run check` → `bun run build` → `bun test` against a PostgreSQL 17 service container (synthetic password, throw-away) → fails if **any** test is skipped, so the database suites cannot silently disappear → `bun audit --prod` and `bun audit --audit-level=high` → Playwright browsers → `bun run test:e2e --workers=2` on the fresh build (full local runs with the default worker count showed 1-2 load-related WebKit/Firefox timeouts that pass in isolation; with 2 workers 311/311 passed) (the CSP test needs it) → traces uploaded on failure only |
| `container` (30 min) | `docker build` → `deploy/scripts/smoke-local.sh` (migrations as a separate role, verified TLS 1.3 PostgreSQL 17, startup refusals, read-only root, allowlist) → `caddy validate` and `docker compose config` |

No dependency or browser cache is used (nothing a pull request could poison). The e2e job needs
internet access (the Telegram SDK is loaded from telegram.org by the app under test).

## `publish-image.yml` (manual: `workflow_dispatch`)

Runs only when the repository is `VladimirNilov28/kitty-manager` and the ref is `refs/heads/main`.

1. `verify`: calls `ci.yml` again on this exact commit.
2. `publish` (needs `verify`; the only job with `id-token: write`): validates inputs (the optional
   `release_tag` must look like `v0.1.0-alpha`; the login server must be `<ACR_NAME>-<hash>.azurecr.io`;
   the checkout must equal the triggering SHA) → `azure/login` with the OIDC variables and
   `allow-no-subscriptions: true` (the identity has repository permissions only, no management-plane
   reader role) → `az acr login --name <ACR_NAME> --suffix <hash>` → `docker build --platform
   linux/amd64` with the revision label → check the label equals the commit → push
   `<login server>/kitty-manager:sha-<commit>` (and the release tag if given) → read the digest →
   `docker pull` the digest and check its revision label again → job summary with the exact
   `kittyctl.sh migrate|deploy <ref>` commands.

Event data (the input) reaches shell code only through environment variables, never through `${{ }}` in
a script. `latest` is never pushed; production always uses the digest. ACR tags are mutable, which is why
the digest is the identity.

Repository variables (identifiers, not secrets): `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
`AZURE_SUBSCRIPTION_ID`, `ACR_NAME`, `ACR_LOGIN_SERVER`. No Azure client secret, registry password or
ACR admin credential exists or is needed.

## Azure OIDC

The user-assigned managed identity `id-kitty-manager-github` (Container Registry Repository Writer) has a
federated credential for the immutable subject
`repo:VladimirNilov28@90391058/kitty-manager@1472967079:ref:refs/heads/main`, so only runs on `main` of
this repository (identified by owner and repository id) can obtain a token. For that subject format
the repository's OIDC subject claim must use the immutable ids; if the login fails with a subject
mismatch (AADSTS700213 or "No matching federated identity record"), decode the token claim shown in the
failed run's log (it is not secret) and compare it with the federated credential.

### Testing OIDC for the first time  [Azure, untested]

1. Push `main` (below), wait for `ci.yml` to pass.
2. Actions → **Publish image** → Run workflow on `main` (optionally `release_tag=v0.1.0-alpha`).
3. Read the steps: `Log in to Azure (OIDC)` proves the federation, `Log in to the registry` proves the
   ABAC repository permission, the push step proves write access to the `kitty-manager` repository.
4. Typical failures: subject mismatch (above); `AuthorizationFailed` on `az acr login` (the identity
   needs the Repository Writer role scoped to the repository, and the ABAC condition must allow
   `kitty-manager`); `denied` on push (same); `allow-no-subscriptions` missing (not an issue here).

## Required Actions allowlist (Settings → Actions → General)

Allowed actions are restricted and full-length SHA pinning is mandatory, so add exactly these entries
(the pinned SHAs are the commits of the named releases, resolved through the GitHub API when this was
written):

```
actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
oven-sh/setup-bun@0c5077e51419868618aeaa5fe8019c62421857d6
azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906
```

| Action | Release | Why |
| --- | --- | --- |
| `actions/checkout` | v7.0.1 | source checkout |
| `actions/upload-artifact` | v7.0.2 | traces of failed browser tests |
| `oven-sh/setup-bun` | v2.2.0 | the official Bun installer (pinned to Bun 1.4.5) |
| `azure/login` | v3.1.0 | OIDC login (Microsoft) |

Everything else (Docker build/push, `az acr login`, the smoke test, Caddy validation) uses tools already
on the runner, to keep third-party code to a minimum. `.github/dependabot.yml` proposes SHA updates
weekly as pull requests; review each one and add the new SHA to the allowlist.

Other settings already made by the owner and relied on: read-only default workflow permissions, approval
for outside contributors' runs, Actions cannot create or approve pull requests, branch ruleset with no
deletion, no force-push and linear history.

## Secret scanning in CI

Not included: a scanner would need either a third-party Action or a container image pinned by digest,
and the digest was not available when this was written. Scan before every push as described in
`docs/security-review.md` and below, and consider GitHub's push protection and secret scanning
(Settings → Code security), which are free for public repositories.

```sh
docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:latest detect --source /repo --no-git --redact -c /repo/.gitleaks.toml
docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:latest detect --source /repo --redact -c /repo/.gitleaks.toml   # history, after the first commit
```

## First Git push

The local repository is on branch `master` with **no commits**; the remote default branch is `main`.

```sh
git status --short                      # review the file set; nothing under deploy/ except templates
git add -n . | head -200                # dry run: what would be committed
git add .
git commit -m "Initial commit: Kitty Manager 0.1.0-alpha"
git branch -M main
git remote add origin https://github.com/VladimirNilov28/kitty-manager.git
git push -u origin main
```

The ruleset requires linear history and forbids deletion and force-push; a single commit satisfies it.
Before the push: rotate nothing unless a real secret was found; confirm `git ls-files | grep -E '\.env$|\.pem$|\.kittybackup$'`
prints nothing; check the author identity (`git config user.name user.email`).
