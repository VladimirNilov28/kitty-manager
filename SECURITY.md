# Security policy

Kitty Manager is **alpha software**. It has had an internal security review (`docs/security-review.md`),
which is not an independent audit, and it has not been tested on real devices. Do not use it for real
passwords yet.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**, not in public issues or pull requests:

- Use GitHub's private vulnerability reporting: on the repository page choose **Security → Report a
  vulnerability** (https://github.com/VladimirNilov28/kitty-manager/security/advisories/new).

> Operator task: private vulnerability reporting must be enabled in the repository settings
> (Settings → Code security → Private vulnerability reporting) before the repository is announced. No
> e-mail address is published here on purpose; add one only if the owner sets it up.

Include what you found, how to reproduce it, the affected version or commit, and the impact you
expect. Use synthetic data only.

**Never post real credentials in an issue, advisory or pull request:** no Telegram bot tokens, database
passwords, recovery keys, backup files or passwords, session cookies, or real `initData`. If you
find a secret that was committed by mistake, report it privately so it can be rotated.

## Supported versions

Only the latest commit on `main` and the most recent `v0.1.x-alpha` release receive fixes. There are no
long-term support branches yet.

## What to expect

This is a small project without a dedicated security team. Reports are acknowledged on a best-effort
basis; there is no bounty. Please give a reasonable period to fix an issue before disclosing it
publicly.

## Scope and known limitations

Reports about the documented limitations are welcome but are not vulnerabilities by themselves:
a malicious server operator deleting or rolling back data, a malicious frontend or Telegram SDK,
compromise of the user's device or Telegram client, and first-account provisioning
(`docs/threat-model.md`, `docs/security-review.md`).
