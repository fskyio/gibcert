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

Deploy targets with `host` run `ssh` as a child of the service. The `identity-file` and `known-hosts` files must be readable by the user the service runs as, and that user's `HOME` determines which `~/.ssh/config` ssh reads. The shipped unit sets `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, which permits outbound ssh connections. See [Remote deploy](remote-deploy.md).
