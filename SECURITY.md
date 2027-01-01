# Security

## Reporting a vulnerability

Please do not report security vulnerabilities through public issue trackers.

Send a description of the issue to **contact@fsky.io** over e-mail or **ethereal@telepath.im** on XMPP (with OMEMO). Include steps to reproduce, affected versions, and any relevant config or error output (sanitized). You will receive a response within a few days.

## Key and credential handling

- Canonical certificate keys and account keys are written with mode `0600`. Canonical `accounts/` and `cas/` directories are created with mode `0700`. Deployed keys may retain trusted group access or use an explicit mode such as `0640`.
- DNS API credentials are read from config at runtime and never written to disk by gibcert.
- Subprocesses spawned by gibcert run with scrubbed environments:
  - External DNS providers (`gibdns`), `nsupdate`, `ssh`, and deploy/reload hooks use explicit environment allowlists so `CREDENTIALS_DIRECTORY` and `env`-sourced API secrets do not leak across process boundaries.
  - External `secret` helper commands strip `CREDENTIALS_DIRECTORY` and `GIBCERT_*` variables while preserving tool-specific environment variables (such as `GNUPGHOME` or `VAULT_ADDR`).
  - Standalone HTTP-01 and TLS-ALPN-01 challenge listeners run in an isolated ephemeral child process (`__standalone`) with a minimal environment and no access to configuration, canonical state, or private keys.
- Canonical certificate files are replaced as one generation that can be finished after an interruption. Deployment verifies that key, certificate, and chain belong together and never installs a mix.
- Deploy targets stage all files and attributes before hooks, replace each file atomically, and roll back earlier replacements on ordinary installation errors. Multi-file switching is not crash-atomic; use stop/start hooks to exclude concurrent service reads.
- Backups (`.gibcert-backup-*`) of replaced files are created owner-only (`0600`, owned by the gibcert process user) and get the original attributes back only when a rollback restores them.
- Destinations are opened without following symbolic links and must be regular files. A local symlink destination is never read through; it is replaced by a regular file with a warning. Remote receivers refuse symlink destinations.
- On Unix, a deployed private key inherits the existing file's attributes only when that file is trusted: its directory is not writable by group or other, and the file is owned by the gibcert process user or the directory's owner. This check applies when `mode` is omitted, or when running as root with `owner` or `group` omitted. Otherwise gibcert warns and uses its own defaults; explicit attributes always win.
- An inherited private-key mode loses other-access and execute bits (for example `0644` becomes `0640`, with a warning). An explicit `mode` on a key block may not grant other access or execute.
- Remote deployment uses the standalone `gibcert-receive` binary (zero external dependencies, no network client, no config parser). Dry-run checks (`gibcert host test`) send SHA-256 digests instead of raw private key material.
- For remote deploy, `restrict,command="/usr/local/bin/gibcert-receive"` in `authorized_keys` alone prevents a pty, forwarding, and other commands, but an unconstrained receiver still installs any absolute path the login user can write and runs any hook as that user. Enforce receiver-side policy flags (`--allow-dir PATH`, `--no-hooks`, or exact-match `--allow-hook COMMAND`) in the forced command alongside a dedicated unprivileged login user and setgid directory. See [docs/remote-deploy.md](docs/remote-deploy.md).

## Privilege separation

Deploy tracking state and its lock can be stored separately from issuer state using `--deploy-state-dir` (`GIBCERT_DEPLOY_STATE_DIR`). Combined with `--no-deploy` (on `renew`, `apply`, and `ech reconcile`) and `gibcert deploy --all`, you can run issuance under an unprivileged account with zero deploy/SSH/reload permissions and run deployment under a separate account with read-only access to `--state-dir` and zero DNS/ACME/CA credentials. See [docs/systemd.md](docs/systemd.md).
