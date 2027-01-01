# Systemd Setup

The repository includes example systemd units in `contrib/systemd/`.

- `gibcert.service` runs one renewal and deployment-reconciliation pass.
- `gibcert.timer` runs the service daily with additional randomized delay.

## Install Units

Install the binary first:

```sh
make install PREFIX=/usr
```

Then install the units:

```sh
install -Dm0644 contrib/systemd/gibcert.service /etc/systemd/system/gibcert.service
install -Dm0644 contrib/systemd/gibcert.timer /etc/systemd/system/gibcert.timer
systemctl daemon-reload
systemctl enable --now gibcert.timer
```

## Check A Configuration Before Enabling

```sh
gibcert --config /etc/gibcert/gibcert.scfg --state-dir /var/lib/gibcert check
gibcert --config /etc/gibcert/gibcert.scfg --state-dir /var/lib/gibcert plan
```

## Run Manually

```sh
systemctl start gibcert.service
journalctl -u gibcert.service
```

The shipped service runs:

```sh
/usr/bin/gibcert --config /etc/gibcert/gibcert.scfg --state-dir /var/lib/gibcert --log-format text renew --verbose
```

## Credentials

Secrets can be supplied with systemd credentials:

```ini
LoadCredential=powerdns-api-key:/etc/gibcert/powerdns-api-key
```

Then reference the credential in `gibcert.scfg`:

```scfg
secret api-key {
  systemd-credential powerdns-api-key
}
```

## Timer Behavior

The example timer runs once per day at 03:17 and has `RandomizedDelaySec=6h`. `gibcert renew` also has its own ACME jitter, with a default maximum of 5 minutes per due certificate.

Each pass also retries pending deployments and success hooks for otherwise-current certificates, without reissuing them, and reconciles configured `ech` blocks (key rotation, retiring-key purge, deployments, and `HTTPS`/`SVCB` DNS updates). Deployment-only and ECH work have no ACME jitter.

If you rotate ECH keys more frequently than once a day (for example `rotate.every 6h` or `rotate.grace-period 2h`), add a second timer running `gibcert ech reconcile --all` on a shorter interval (for example hourly) so keys rotate and expired retiring keys are purged promptly. The shared state lock prevents overlap with `gibcert renew`.

The two delays solve different problems:

- The systemd timer spreads service starts across machines.
- gibcert jitter spreads individual ACME renewals inside one run.

## Service Hardening

The example service uses systemd directory helpers:

- `StateDirectory=gibcert`
- `CacheDirectory=gibcert`
- `RuntimeDirectory=gibcert`
- `ConfigurationDirectory=gibcert`

It also applies several hardening options. Adjust the service if your deploy hooks need extra permissions, access to paths blocked by hardening, or a different binary location.

## Remote Deploy

Deploy targets with `host` run `ssh` as a child of the service, invoking `gibcert-receive` on each remote target. The `identity-file` and `known-hosts` files must be readable by the user the service runs as, and that user's `HOME` determines which `~/.ssh/config` ssh reads. The shipped unit sets `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, which permits outbound ssh connections. Subprocess environments are scrubbed so `CREDENTIALS_DIRECTORY` is never inherited by `ssh` or deploy hooks. See [Remote deploy](remote-deploy.md).

## Privilege-Separated Two-Phase Setup

If you want to keep ACME/DNS credentials and account/CA signing keys out of the process that writes `/etc` service paths, reloads services, or holds SSH deploy keys, split issuance and deployment into two units using `--no-deploy`, `--deploy-state-dir`, and `gibcert deploy --all`:

1. **Issuer unit (`gibcert-issue.service`)**: runs as a dedicated unprivileged user (`User=gibcert`) with `LoadCredential=` for DNS/EAB secrets, write access only to `/var/lib/gibcert`, and zero deploy/SSH/reload privileges:

   ```ini
   [Service]
   Type=oneshot
   User=gibcert
   ExecStart=/usr/bin/gibcert --config /etc/gibcert/gibcert.scfg --state-dir /var/lib/gibcert --deploy-state-dir /var/lib/gibcert-deploy renew --no-deploy --verbose
   ```

2. **Deployer unit (`gibcert-deploy.service`)**: runs without DNS/EAB credentials, with **read-only** access to `/var/lib/gibcert` (`ReadOnlyPaths=/var/lib/gibcert`) and write access to `/var/lib/gibcert-deploy` (`StateDirectory=gibcert-deploy`), plus the deploy target paths, SSH deploy key, or reload privileges:

   ```ini
   [Service]
   Type=oneshot
   ReadOnlyPaths=/var/lib/gibcert
   StateDirectory=gibcert-deploy
   ExecStart=/usr/bin/gibcert --config /etc/gibcert/gibcert.scfg --state-dir /var/lib/gibcert --deploy-state-dir /var/lib/gibcert-deploy deploy --all --verbose
   ```

Deploy tracking state (`certs/*.json`, `ech/*.json`, and `deploy.lock`) lives inside `--deploy-state-dir`, so `gibcert deploy --all` never writes to `--state-dir`. The deployer does not wait for the issuer: it refuses a certificate whose files are only partly replaced, and installs it on its next run, after the issuer has finished. For ECH blocks with both `deploy` and `dns` targets, `renew --no-deploy` holds back DNS publication for a newly staged key until `gibcert deploy --all` records all deploy targets updated, and the next `renew --no-deploy` (or `ech reconcile --no-deploy --all`) publishes DNS and promotes the key.
