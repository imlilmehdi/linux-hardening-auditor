# Linux Hardening Auditor

A dependency-free, strictly **read-only** Python auditor for Linux hosts and
offline filesystem snapshots. It scores a system against a practical
hardening baseline — SSH, accounts, sudo/PAM, file permissions, SUID/SGID
inventory, kernel/sysctl settings, mount options, risky services, firewall,
automatic updates, audit/logging and time synchronisation — and explains
every finding with evidence and a concrete remediation step.

It never changes configuration, never opens a network connection, and redacts
password hashes and token-like values from its own evidence. Because it can
audit a snapshot directory (`--root`), it also works in CI against a golden
image, a container rootfs, or a mounted disk image before first boot.

## Features

- Around 60 checks across 13 categories, each with severity
  (`info`–`critical`), status (`pass`/`warn`/`fail`/`n/a`), evidence and fix
- Weighted 0–100 score with letter grade; `warn` counts half, `n/a` is excluded
- Correct OpenSSH semantics: `Include` files and first-obtained-value-wins
- Baseline diffing: regressions, resolved findings and score delta versus a
  previous JSON report, for drift detection in cron/systemd timers/CI
- Console summary, machine-readable JSON, and a self-contained dark HTML report
- Meaningful exit codes for automation: `--fail-on high` exits `2` when a
  failed check is at least that severe
- Category filtering (`--checks ssh,kernel,firewall`) for focused audits
- No third-party packages; Python 3.10+ standard library only

## What it checks

| Category | Examples |
| --- | --- |
| `ssh` | Root/password/empty-password login, X11 & TCP forwarding, weak ciphers/MACs/KEX, `MaxAuthTries`, host-key and config permissions |
| `accounts` | Extra UID 0 accounts, system-account shells, empty passwords, legacy hash algorithms, password aging, umask |
| `sudo` / `pam` | `NOPASSWD` and broad `ALL=(ALL) ALL` grants, sudoers permissions, password quality, account lockout |
| `files` | `/etc/passwd`, `/etc/shadow`, sudoers and GRUB permissions, world-writable files, SUID/SGID baseline inventory, cron directory permissions |
| `kernel` | IP forwarding, rp_filter, SYN cookies, redirects, ASLR, kptr/dmesg restrictions, ptrace scope, protected links, disabled legacy modules |
| `mounts` | `nodev`/`nosuid`/`noexec` on `/tmp`, `/var/tmp`, `/dev/shm`, `nodev` on `/home` |
| `services` / `firewall` | Enabled legacy services (telnet, rsh, TFTP, FTP, …), host-firewall presence, fail2ban |
| `updates` / `logging` / `time` / `boot` | Automatic security updates, auditd, persistent journald/rsyslog, logrotate, chrony/timesyncd, GRUB password |

## Quick start

```bash
# Audit the current host (run with sudo for shadow/host-key checks)
sudo python3 src/linux_hardening_auditor.py --json report.json --html report.html

# Audit an offline snapshot / golden image / mounted rootfs
python3 src/linux_hardening_auditor.py --root /mnt/image-root

# Focused audit, CI gate on high-severity failures
python3 src/linux_hardening_auditor.py --checks ssh,accounts,firewall --fail-on high

# Drift detection against last week's report
python3 src/linux_hardening_auditor.py --baseline report-last-week.json --json report.json
```

Example output:

```text
[FAIL] high     ssh.permitrootlogin: SSH root login disabled or key-only
       evidence: permitrootlogin yes
       fix: Set 'PermitRootLogin no' (or prohibit-password) in sshd_config.
[WARN] medium   firewall.present: A host firewall is configured
       evidence: firewall configuration present (nftables) but active state cannot be confirmed from files alone
       fix: Enable a default-deny host firewall (UFW, nftables or firewalld) and allow only required ports.
Score: 83.0% (grade B) — 23 pass, 24 warn, 1 fail, 1 n/a of 49 checks
```

Sanitized hardening snippets to start from are in [`examples/`](examples/).

## Tests

Tests build synthetic hardened and deliberately weak root filesystems in a
temporary directory — no real host files or credentials are involved:

```bash
python3 -m unittest discover -s tests -v
```

## Limitations (by design)

- File-based auditing: it reads configuration, not live kernel state, so a
  sysctl value that was changed at runtime without persisting it (or the
  reverse) is reported from the files. It does not run `sshd -T`.
- Firewall *active* state cannot always be proven from files alone; that case
  is reported as `warn`, not as a pass.
- Some checks need privilege (for example `/etc/shadow`); without it they are
  reported as `n/a` rather than guessed.
- It is an auditor, not an auto-fixer: remediation is printed, never applied.
  Review every change against your own environment — for example, a router
  legitimately needs `net.ipv4.ip_forward = 1`.

## Security considerations

Only audit systems you own or are authorized to assess. Reports describe your
security posture, so treat JSON/HTML output as sensitive even though secret
values are redacted from evidence. No credentials belong in this repository.

## Project structure

```text
src/       application source (single-file, standard library only)
examples/  sanitized hardening snippets
tests/     unit tests with synthetic root filesystems
```

## Author

Mehdi Torkaman Pari — Network Engineer & Infrastructure Specialist.

- Website: https://mahditorkamanpari.ir
- GitHub: https://github.com/imlilmehdi

## License

Copyright © 2027 Mehdi Torkaman Pari. All rights reserved. See [LICENSE](LICENSE).
