#!/usr/bin/env python3
"""Linux Hardening Auditor.

A dependency-free, strictly read-only auditor for a Linux host or for an
offline filesystem snapshot (``--root``). It never changes configuration,
never opens a network connection and never prints secret values: password
hashes, private keys and token-like strings are redacted from evidence.

Checks cover SSH, accounts and password policy, sudo, file permissions,
SUID/SGID inventory, kernel/sysctl settings, disabled kernel modules,
mount options, legacy/risky enabled services, firewall configuration
presence, automatic updates, audit/logging, time synchronisation and
bootloader configuration.

Output is a scored console summary plus optional JSON and a self-contained
dark HTML report. A previous JSON report can be supplied as a baseline to
show regressions, resolved findings and the score delta, which makes the
tool suitable for cron, systemd timers and CI gates (``--fail-on``).

Author: Mehdi Torkaman Pari. Copyright (c) 2027. All rights reserved.
"""

from __future__ import annotations

import argparse
import fnmatch
import html
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}
STATUSES = ("pass", "fail", "warn", "info", "na")

_SECRET_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key)\s*[:=]\s*\S+"
)
_HASH_RE = re.compile(r"\$[0-9a-z]+\$[^\s:]{8,}")


def redact(text: str, limit: int = 220) -> str:
    """Remove anything that looks like a secret and truncate evidence."""
    text = _HASH_RE.sub("[redacted-hash]", str(text))
    text = _SECRET_RE.sub(r"\1=[redacted]", text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


@dataclass
class Finding:
    id: str
    category: str
    title: str
    severity: str
    status: str  # pass | fail | warn | info | na
    evidence: str = ""
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity: {self.severity}")
        if self.status not in STATUSES:
            raise ValueError(f"bad status: {self.status}")
        self.evidence = redact(self.evidence)


@dataclass
class Auditor:
    root: Path = field(default_factory=lambda: Path("/"))
    findings: list[Finding] = field(default_factory=list)

    # -- filesystem helpers -------------------------------------------------
    def path(self, relative: str) -> Path:
        return self.root / relative.lstrip("/")

    def read(self, relative: str) -> str | None:
        try:
            return self.path(relative).read_text(errors="replace")
        except (OSError, UnicodeError):
            return None

    def exists(self, relative: str) -> bool:
        return self.path(relative).exists() or self.path(relative).is_symlink()

    def mode(self, relative: str) -> int | None:
        try:
            return stat.S_IMODE(self.path(relative).stat().st_mode)
        except OSError:
            return None

    def add(self, *args, **kwargs) -> Finding:
        finding = Finding(*args, **kwargs)
        self.findings.append(finding)
        return finding

    # -- generic config parsing ---------------------------------------------
    @staticmethod
    def parse_key_values(text: str) -> dict[str, str]:
        """Parse ``key value`` / ``key=value`` files; first value wins.

        First-value-wins matches sshd_config semantics and is also a safe
        conservative choice for the other files parsed here.
        """
        result: dict[str, str] = {}
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if "=" in line and " " not in line.split("=", 1)[0].strip():
                key, value = line.split("=", 1)
            else:
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                key, value = parts
            key = key.strip().lower()
            value = value.strip().strip('"').strip("'")
            # Drop trailing comments that are clearly separated.
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
            result.setdefault(key, value)
        return result

    def read_sshd_config(self) -> dict[str, str]:
        """Read sshd_config plus one level of Include globs (first wins)."""
        merged: dict[str, str] = {}
        main = self.read("etc/ssh/sshd_config")
        if main is None:
            return merged
        # Includes at the top of the main file take precedence in OpenSSH
        # because the first obtained value is used.
        for raw in main.splitlines():
            line = raw.strip()
            if line.lower().startswith("include "):
                pattern = line.split(None, 1)[1].strip()
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                base = self.path(str(Path(pattern).parent))
                if base.is_dir():
                    for candidate in sorted(base.iterdir()):
                        if fnmatch.fnmatch(candidate.name, Path(pattern).name):
                            try:
                                text = candidate.read_text(errors="replace")
                            except OSError:
                                continue
                            for k, v in self.parse_key_values(text).items():
                                merged.setdefault(k, v)
        for k, v in self.parse_key_values(main).items():
            if k != "include":
                merged.setdefault(k, v)
        return merged

    # -- check groups ---------------------------------------------------------
    def check_ssh(self) -> None:
        cfg = self.read_sshd_config()
        if not cfg and not self.exists("etc/ssh/sshd_config"):
            self.add("ssh.present", "ssh", "OpenSSH server configuration",
                     "info", "na", "etc/ssh/sshd_config not found",
                     "Install OpenSSH only if remote shell access is required.")
            return

        def expect(key, good, severity, title, remediation, bad=None):
            value = cfg.get(key)
            if value is None:
                status, evidence = "warn", f"{key} is not set explicitly (compiled default applies)"
            elif value.lower() in good:
                status, evidence = "pass", f"{key} {value}"
            elif bad and value.lower() in bad:
                status, evidence = "fail", f"{key} {value}"
            else:
                status, evidence = "warn", f"{key} {value}"
            self.add(f"ssh.{key}", "ssh", title, severity, status, evidence, remediation)

        expect("permitrootlogin", {"no", "prohibit-password", "forced-commands-only"},
               "high", "SSH root login disabled or key-only",
               "Set 'PermitRootLogin no' (or prohibit-password) in sshd_config.",
               bad={"yes"})
        expect("passwordauthentication", {"no"}, "high",
               "SSH password authentication disabled",
               "Use key-based authentication: 'PasswordAuthentication no'.",
               bad={"yes"})
        expect("permitemptypasswords", {"no"}, "critical",
               "SSH empty passwords rejected",
               "Set 'PermitEmptyPasswords no'.", bad={"yes"})
        expect("pubkeyauthentication", {"yes"}, "medium",
               "SSH public-key authentication enabled",
               "Set 'PubkeyAuthentication yes'.", bad={"no"})
        expect("x11forwarding", {"no"}, "medium", "SSH X11 forwarding disabled",
               "Set 'X11Forwarding no' unless it is explicitly required.", bad={"yes"})
        expect("allowtcpforwarding", {"no", "local"}, "low",
               "SSH TCP forwarding restricted",
               "Set 'AllowTcpForwarding no' unless forwarding is required.")
        expect("hostbasedauthentication", {"no"}, "medium",
               "SSH host-based authentication disabled",
               "Set 'HostbasedAuthentication no'.", bad={"yes"})
        expect("ignorerhosts", {"yes"}, "medium", "SSH .rhosts files ignored",
               "Set 'IgnoreRhosts yes'.", bad={"no"})

        for key, maximum, severity, title, remediation in (
            ("maxauthtries", 4, "medium", "SSH MaxAuthTries is low",
             "Set 'MaxAuthTries 4' or lower."),
            ("logingracetime", 60, "low", "SSH LoginGraceTime is short",
             "Set 'LoginGraceTime 60' or lower."),
            ("maxsessions", 4, "low", "SSH MaxSessions is limited",
             "Set 'MaxSessions 4' or lower."),
        ):
            raw = cfg.get(key)
            try:
                value = int(re.sub(r"[^0-9]", "", raw or ""))
            except ValueError:
                value = None
            if raw is None or value is None:
                status, evidence = "warn", f"{key} is not set explicitly"
            elif value <= maximum:
                status, evidence = "pass", f"{key} {raw}"
            else:
                status, evidence = "fail", f"{key} {raw} (recommended <= {maximum})"
            self.add(f"ssh.{key}", "ssh", title, severity, status, evidence, remediation)

        weak = []
        for key in ("ciphers", "macs", "kexalgorithms"):
            value = cfg.get(key, "").lower()
            for marker in ("3des", "arcfour", "des-cbc", "md5", "sha1", "diffie-hellman-group1"):
                if marker in value:
                    weak.append(f"{key} contains {marker}")
        self.add("ssh.weak-crypto", "ssh", "No weak SSH ciphers/MACs/KEX configured",
                 "high", "fail" if weak else "pass",
                 "; ".join(weak) if weak else "no weak algorithm names in sshd_config",
                 "Remove 3DES/RC4/DES/MD5/SHA1/group1 algorithms from sshd_config.")

        mode = self.mode("etc/ssh/sshd_config")
        if mode is not None:
            ok = mode & 0o077 == 0
            self.add("ssh.config-permissions", "ssh", "sshd_config is not group/world accessible",
                     "medium", "pass" if ok else "fail",
                     f"etc/ssh/sshd_config mode {mode:04o}",
                     "chmod 600 /etc/ssh/sshd_config and keep root ownership.")

        host_keys = []
        ssh_dir = self.path("etc/ssh")
        if ssh_dir.is_dir():
            for entry in sorted(ssh_dir.iterdir()):
                if entry.name.startswith("ssh_host_") and entry.name.endswith("_key"):
                    try:
                        key_mode = stat.S_IMODE(entry.stat().st_mode)
                    except OSError:
                        continue
                    if key_mode & 0o077:
                        host_keys.append(f"{entry.name} mode {key_mode:04o}")
        self.add("ssh.host-key-permissions", "ssh", "SSH host private keys are root-only",
                 "critical", "fail" if host_keys else "pass",
                 "; ".join(host_keys) if host_keys else "no group/world-accessible host keys found",
                 "chmod 600 /etc/ssh/ssh_host_*_key; regenerate keys that were exposed.")

    def check_accounts(self) -> None:
        passwd = self.read("etc/passwd")
        if passwd is None:
            self.add("accounts.passwd", "accounts", "Account database readable",
                     "medium", "na", "etc/passwd not found",
                     "Audit a complete Linux root filesystem.")
            return
        uid0, system_shells, empty_shell = [], [], []
        login_shells = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/fish", "/usr/bin/bash", "/usr/bin/zsh"}
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) != 7:
                continue
            name, _pw, uid, _gid, _gecos, _home, shell = parts
            try:
                uid_i = int(uid)
            except ValueError:
                continue
            if uid_i == 0 and name != "root":
                uid0.append(name)
            if 1 <= uid_i < 1000 and shell in login_shells:
                system_shells.append(f"{name} ({shell})")
            if not shell:
                empty_shell.append(name)
        self.add("accounts.uid0", "accounts", "Only root has UID 0", "critical",
                 "fail" if uid0 else "pass",
                 "extra UID 0 accounts: " + ", ".join(uid0) if uid0 else "root is the only UID 0 account",
                 "Remove or re-UID every non-root UID 0 account; investigate how it was created.")
        self.add("accounts.system-shells", "accounts", "System accounts have no login shell",
                 "medium", "warn" if system_shells else "pass",
                 "; ".join(system_shells) if system_shells else "no system account uses an interactive shell",
                 "Set system accounts to /usr/sbin/nologin or /bin/false.")
        if empty_shell:
            self.add("accounts.empty-shell", "accounts", "No account has an empty shell field",
                     "low", "warn", ", ".join(empty_shell),
                     "Give every account an explicit shell or nologin.")

        shadow = self.read("etc/shadow")
        if shadow is None:
            self.add("accounts.shadow", "accounts", "Shadow password file check",
                     "medium", "na", "etc/shadow not readable (run as root for this check)",
                     "Re-run with sufficient privilege to audit password fields.")
        else:
            empty_pw, legacy = [], []
            for line in shadow.splitlines():
                parts = line.split(":")
                if len(parts) < 2:
                    continue
                name, hashed = parts[0], parts[1]
                if hashed == "":
                    empty_pw.append(name)
                elif hashed.startswith(("$1$", "$5$")):
                    legacy.append(name)  # MD5-crypt / SHA-256-crypt
            self.add("accounts.empty-passwords", "accounts", "No account has an empty password",
                     "critical", "fail" if empty_pw else "pass",
                     "empty-password accounts: " + ", ".join(empty_pw) if empty_pw else "no empty password fields",
                     "Lock empty-password accounts immediately (passwd -l) and investigate.")
            self.add("accounts.legacy-hashes", "accounts", "No legacy password hash algorithms",
                     "medium", "warn" if legacy else "pass",
                     "legacy-hash accounts: " + ", ".join(legacy) if legacy else "no MD5/SHA-256-crypt hashes found",
                     "Force a password change so hashes are re-created with yescrypt/SHA-512.")

        login_defs = self.parse_key_values(self.read("etc/login.defs") or "")
        for key, maximum, title in (
            ("pass_max_days", 365, "Password maximum age is bounded"),
            ("pass_warn_age", None, "Password expiry warning is configured"),
        ):
            raw = login_defs.get(key)
            try:
                value = int(raw) if raw is not None else None
            except ValueError:
                value = None
            if value is None:
                status, evidence = "warn", f"{key.upper()} is not set in etc/login.defs"
            elif maximum is not None and value > maximum:
                status, evidence = "fail", f"{key.upper()} {value} (recommended <= {maximum})"
            elif value <= 0:
                status, evidence = "warn", f"{key.upper()} {value}"
            else:
                status, evidence = "pass", f"{key.upper()} {value}"
            self.add(f"accounts.{key}", "accounts", title, "low", status, evidence,
                     "Set PASS_MAX_DAYS and PASS_WARN_AGE in /etc/login.defs to your policy.")

        umask_raw = login_defs.get("umask", "")
        try:
            umask = int(umask_raw, 8) if umask_raw else None
        except ValueError:
            umask = None
        if umask is None:
            status, evidence = "warn", "UMASK is not set in etc/login.defs"
        elif umask & 0o027 == 0o027:
            status, evidence = "pass", f"UMASK {umask_raw}"
        else:
            status, evidence = "warn", f"UMASK {umask_raw} is more permissive than 027"
        self.add("accounts.umask", "accounts", "Default umask is restrictive (027 or stricter)",
                 "low", status, evidence, "Set UMASK 027 in /etc/login.defs.")

    def check_sudo_and_pam(self) -> None:
        sudo_texts = []
        main = self.read("etc/sudoers")
        if main:
            sudo_texts.append(("etc/sudoers", main))
        sudoers_d = self.path("etc/sudoers.d")
        if sudoers_d.is_dir():
            for entry in sorted(sudoers_d.iterdir()):
                if entry.is_file() and "." not in entry.name:
                    try:
                        sudo_texts.append((f"etc/sudoers.d/{entry.name}",
                                           entry.read_text(errors="replace")))
                    except OSError:
                        pass
        if not sudo_texts:
            self.add("sudo.present", "sudo", "Sudo configuration", "info", "na",
                     "no sudoers file found", "Install sudo only if delegated admin access is needed.")
        else:
            nopasswd, broad = [], []
            for source, text in sudo_texts:
                for raw in text.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "NOPASSWD" in line:
                        nopasswd.append(source)
                    if re.search(r"\bALL\s*=\s*\(ALL(?::ALL)?\)\s*ALL\b", line) and not line.startswith(("root", "%admin", "%sudo", "%wheel")):
                        broad.append(source)
            self.add("sudo.nopasswd", "sudo", "No NOPASSWD sudo rules", "high",
                     "warn" if nopasswd else "pass",
                     "NOPASSWD in: " + ", ".join(sorted(set(nopasswd))) if nopasswd else "no NOPASSWD rules found",
                     "Require a password for sudo, or scope NOPASSWD to one exact command.")
            self.add("sudo.broad-rules", "sudo", "No unexpected full-root sudo grants", "high",
                     "warn" if broad else "pass",
                     "broad ALL=(ALL) ALL grants in: " + ", ".join(sorted(set(broad))) if broad else "no unexpected broad grants found",
                     "Grant least-privilege commands instead of ALL=(ALL) ALL.")
            mode = self.mode("etc/sudoers")
            if mode is not None:
                self.add("sudo.permissions", "sudo", "sudoers is root-only writable", "high",
                         "pass" if mode & 0o022 == 0 else "fail",
                         f"etc/sudoers mode {mode:04o}",
                         "chmod 440 /etc/sudoers and edit only with visudo.")

        pam_text = ""
        for name in ("etc/pam.d/common-password", "etc/pam.d/system-auth", "etc/pam.d/password-auth"):
            text = self.read(name)
            if text:
                pam_text += text + "\n"
        if pam_text:
            quality = "pam_pwquality" in pam_text or "pam_cracklib" in pam_text
            self.add("pam.password-quality", "pam", "Password quality module is in the PAM stack",
                     "medium", "pass" if quality else "warn",
                     "pam_pwquality/pam_cracklib present" if quality else "no password-quality module found",
                     "Enable pam_pwquality with a minimum length and complexity policy.")
        faillock_cfg = self.read("etc/security/faillock.conf") or ""
        faillock = "pam_faillock" in pam_text or bool(faillock_cfg.strip())
        self.add("pam.lockout", "pam", "Account lockout after failed logins is configured",
                 "medium", "pass" if faillock else "warn",
                 "faillock configuration found" if faillock else "no pam_faillock/faillock.conf found",
                 "Configure pam_faillock (deny=5, unlock_time=900) for local and SSH logins.")

    def check_file_permissions(self) -> None:
        expectations = [
            ("etc/passwd", 0o644, "medium"),
            ("etc/group", 0o644, "medium"),
            ("etc/shadow", 0o640, "critical"),
            ("etc/gshadow", 0o640, "critical"),
            ("etc/sudoers", 0o440, "high"),
            ("boot/grub/grub.cfg", 0o600, "medium"),
            ("boot/grub2/grub.cfg", 0o600, "medium"),
        ]
        for relative, maximum, severity in expectations:
            mode = self.mode(relative)
            if mode is None:
                continue
            ok = mode & ~maximum == 0
            self.add(f"files.{relative.replace('/', '-')}", "files",
                     f"{relative} permissions are {maximum:04o} or stricter",
                     severity, "pass" if ok else "fail",
                     f"{relative} mode {mode:04o}",
                     f"chmod {maximum:04o} /{relative} and verify root ownership.")

        # World-writable files in a bounded set of system directories.
        world_writable: list[str] = []
        for base in ("etc", "usr/local/bin", "usr/local/sbin"):
            directory = self.path(base)
            if not directory.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(directory):
                dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
                for name in filenames:
                    candidate = Path(dirpath) / name
                    try:
                        if candidate.is_symlink():
                            continue
                        if stat.S_IMODE(candidate.stat().st_mode) & 0o002:
                            world_writable.append(str(candidate.relative_to(self.root)))
                    except (OSError, ValueError):
                        continue
                    if len(world_writable) >= 20:
                        break
        self.add("files.world-writable", "files",
                 "No world-writable files under /etc or /usr/local/{bin,sbin}",
                 "high", "fail" if world_writable else "pass",
                 "; ".join(world_writable[:10]) if world_writable else "none found in scanned directories",
                 "Remove the world-write bit (chmod o-w) and check file ownership.")

        # SUID/SGID inventory in standard binary locations (informational
        # baseline; unexpected entries are what an operator should review).
        suid: list[str] = []
        for base in ("usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin"):
            directory = self.path(base)
            if not directory.is_dir():
                continue
            for entry in directory.iterdir():
                try:
                    if entry.is_symlink() or not entry.is_file():
                        continue
                    if stat.S_IMODE(entry.stat().st_mode) & 0o6000:
                        suid.append(str(entry.relative_to(self.root)))
                except (OSError, ValueError):
                    continue
        known = {"passwd", "su", "sudo", "mount", "umount", "ping", "newgrp",
                 "chsh", "chfn", "gpasswd", "ssh-keysign", "unix_chkpwd",
                 "polkit-agent-helper-1", "pkexec", "fusermount", "at", "crontab"}
        unexpected = [p for p in suid if Path(p).name not in known]
        self.add("files.suid-inventory", "files",
                 "SUID/SGID binaries match a known baseline", "high",
                 "warn" if unexpected else "pass",
                 ("unexpected: " + ", ".join(sorted(unexpected)[:15])) if unexpected
                 else f"{len(suid)} SUID/SGID binaries, all in the known baseline",
                 "Review unexpected SUID/SGID binaries; remove the bit or the package if unused.")

        cron_dirs = ["etc/cron.d", "etc/cron.daily", "etc/cron.hourly",
                     "etc/cron.weekly", "etc/cron.monthly"]
        loose = [d for d in cron_dirs
                 if (m := self.mode(d)) is not None and m & 0o022]
        self.add("files.cron-permissions", "files",
                 "Cron directories are not group/world writable", "high",
                 "fail" if loose else "pass",
                 "writable: " + ", ".join(loose) if loose else "cron directories are root-controlled",
                 "chmod 700 /etc/cron.* directories (or 755 without write for others).")

    def check_kernel(self) -> None:
        sysctl: dict[str, str] = {}
        for relative in ("etc/sysctl.conf",):
            text = self.read(relative)
            if text:
                sysctl.update(self.parse_key_values(text))
        for base in ("etc/sysctl.d", "usr/lib/sysctl.d", "run/sysctl.d"):
            directory = self.path(base)
            if directory.is_dir():
                for entry in sorted(directory.iterdir()):
                    if entry.name.endswith(".conf") and entry.is_file():
                        try:
                            # Later files override earlier ones for sysctl.d.
                            sysctl.update(self.parse_key_values(
                                entry.read_text(errors="replace")))
                        except OSError:
                            pass
        expectations = [
            ("net.ipv4.ip_forward", {"0"}, "medium",
             "IPv4 forwarding disabled (unless this host is a router)"),
            ("net.ipv4.conf.all.rp_filter", {"1", "2"}, "medium",
             "Reverse-path filtering enabled"),
            ("net.ipv4.tcp_syncookies", {"1"}, "medium", "TCP SYN cookies enabled"),
            ("net.ipv4.conf.all.accept_redirects", {"0"}, "medium",
             "ICMP redirects not accepted"),
            ("net.ipv4.conf.all.send_redirects", {"0"}, "low",
             "ICMP redirects not sent"),
            ("net.ipv4.icmp_echo_ignore_broadcasts", {"1"}, "low",
             "Broadcast ICMP echo ignored"),
            ("net.ipv6.conf.all.accept_redirects", {"0"}, "medium",
             "IPv6 ICMP redirects not accepted"),
            ("kernel.dmesg_restrict", {"1"}, "low", "dmesg restricted to privileged users"),
            ("kernel.kptr_restrict", {"1", "2"}, "medium", "Kernel pointers hidden from users"),
            ("kernel.yama.ptrace_scope", {"1", "2", "3"}, "medium",
             "ptrace scope restricted"),
            ("kernel.randomize_va_space", {"2"}, "high", "Full ASLR enabled"),
            ("fs.suid_dumpable", {"0"}, "medium", "SUID core dumps disabled"),
            ("fs.protected_hardlinks", {"1"}, "medium", "Protected hardlinks enabled"),
            ("fs.protected_symlinks", {"1"}, "medium", "Protected symlinks enabled"),
            ("kernel.unprivileged_bpf_disabled", {"1", "2"}, "medium",
             "Unprivileged BPF disabled"),
        ]
        for key, good, severity, title in expectations:
            value = sysctl.get(key)
            if value is None:
                status, evidence = "warn", f"{key} is not set in sysctl configuration"
            elif value in good:
                status, evidence = "pass", f"{key} = {value}"
            else:
                status, evidence = "fail", f"{key} = {value} (recommended {'/'.join(sorted(good))})"
            self.add(f"kernel.{key}", "kernel", title, severity, status, evidence,
                     f"Set '{key} = {sorted(good)[0]}' in /etc/sysctl.d/99-hardening.conf and apply with sysctl --system.")

        modprobe = ""
        for base in ("etc/modprobe.d", "usr/lib/modprobe.d"):
            directory = self.path(base)
            if directory.is_dir():
                for entry in sorted(directory.iterdir()):
                    if entry.is_file():
                        try:
                            modprobe += entry.read_text(errors="replace") + "\n"
                        except OSError:
                            pass
        disabled = set(re.findall(r"(?m)^\s*(?:install|blacklist)\s+([\w-]+)", modprobe))
        wanted = {"dccp", "sctp", "rds", "tipc", "usb-storage", "cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf"}
        missing = sorted(wanted - disabled)
        self.add("kernel.disabled-modules", "kernel",
                 "Unused network/filesystem kernel modules are disabled", "low",
                 "pass" if not missing else "warn",
                 "not disabled: " + ", ".join(missing) if missing else "all baseline modules disabled",
                 "Add 'install <module> /bin/false' entries in /etc/modprobe.d for modules you do not use.")

    def check_mounts(self) -> None:
        fstab = self.read("etc/fstab")
        if fstab is None:
            self.add("mounts.fstab", "mounts", "Mount options", "info", "na",
                     "etc/fstab not found", "Audit a complete Linux root filesystem.")
            return
        mounts: dict[str, set[str]] = {}
        for raw in fstab.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 4:
                mounts[parts[1]] = set(parts[3].split(","))
        for mountpoint, required in (
            ("/tmp", {"nodev", "nosuid", "noexec"}),
            ("/var/tmp", {"nodev", "nosuid", "noexec"}),
            ("/dev/shm", {"nodev", "nosuid", "noexec"}),
            ("/home", {"nodev"}),
        ):
            options = mounts.get(mountpoint)
            slug = mountpoint.strip("/").replace("/", "-") or "root"
            if options is None:
                self.add(f"mounts.{slug}", "mounts",
                         f"{mountpoint} is a separate hardened mount", "low", "warn",
                         f"no separate {mountpoint} entry in etc/fstab",
                         f"Use a separate mount or bind mount for {mountpoint} with {','.join(sorted(required))}.")
            else:
                missing = sorted(required - options)
                self.add(f"mounts.{slug}", "mounts",
                         f"{mountpoint} mount options include {','.join(sorted(required))}",
                         "medium", "pass" if not missing else "fail",
                         f"{mountpoint} options: {','.join(sorted(options))}"
                         + (f"; missing {','.join(missing)}" if missing else ""),
                         f"Add {','.join(missing)} to the {mountpoint} entry in /etc/fstab and remount.")

    def check_services_and_firewall(self) -> None:
        risky = {
            "telnet": "Telnet sends credentials in clear text",
            "rsh": "rsh is an unauthenticated legacy protocol",
            "rlogin": "rlogin is an unauthenticated legacy protocol",
            "rexec": "rexec is an unauthenticated legacy protocol",
            "tftp": "TFTP has no authentication",
            "vsftpd": "FTP sends credentials in clear text",
            "proftpd": "FTP sends credentials in clear text",
            "xinetd": "xinetd often exposes legacy services",
            "avahi-daemon": "mDNS service discovery is rarely needed on servers",
            "cups": "printing service is rarely needed on servers",
            "nfs-server": "NFS exports need explicit review",
            "rpcbind": "rpcbind exposes RPC service mapping",
            "snmpd": "SNMP needs strong v3 credentials and ACLs",
        }
        enabled: set[str] = set()
        systemd = self.path("etc/systemd/system")
        if systemd.is_dir():
            for dirpath, _dirnames, filenames in os.walk(systemd):
                for name in filenames:
                    if name.endswith(".service"):
                        enabled.add(name[: -len(".service")])
        found = sorted(s for s in risky if s in enabled)
        self.add("services.risky-enabled", "services",
                 "No legacy/risky services are enabled", "high",
                 "warn" if found else "pass",
                 "; ".join(f"{s} ({risky[s]})" for s in found) if found
                 else "no risky enabled systemd services found",
                 "Disable and mask services you do not need: systemctl disable --now <service>.")

        firewall_markers = [
            ("etc/ufw/ufw.conf", "UFW"),
            ("etc/nftables.conf", "nftables"),
            ("etc/sysconfig/iptables", "iptables"),
            ("etc/firewalld/firewalld.conf", "firewalld"),
            ("etc/iptables/rules.v4", "iptables-persistent"),
        ]
        present = [label for relative, label in firewall_markers if self.exists(relative)]
        ufw_enabled = False
        ufw_conf = self.read("etc/ufw/ufw.conf") or ""
        if re.search(r"(?im)^\s*ENABLED\s*=\s*yes", ufw_conf):
            ufw_enabled = True
        if ufw_enabled:
            status, evidence = "pass", "UFW is present and ENABLED=yes"
        elif present:
            status, evidence = "warn", "firewall configuration present (" + ", ".join(present) + ") but active state cannot be confirmed from files alone"
        else:
            status, evidence = "fail", "no UFW/nftables/iptables/firewalld configuration found"
        self.add("firewall.present", "firewall",
                 "A host firewall is configured", "high", status, evidence,
                 "Enable a default-deny host firewall (UFW, nftables or firewalld) and allow only required ports.")

        fail2ban = self.exists("etc/fail2ban/jail.local") or self.exists("etc/fail2ban/jail.conf")
        self.add("services.bruteforce-protection", "services",
                 "Brute-force protection (fail2ban or equivalent) is present", "low",
                 "pass" if fail2ban else "warn",
                 "fail2ban configuration found" if fail2ban else "no fail2ban configuration found",
                 "Consider fail2ban or SSH rate limiting on internet-facing hosts.")

    def check_updates_logging_time(self) -> None:
        unattended = self.read("etc/apt/apt.conf.d/20auto-upgrades") or ""
        auto_apt = bool(re.search(r'Unattended-Upgrade\s+"1"', unattended))
        dnf_auto = self.exists("etc/dnf/automatic.conf")
        self.add("updates.automatic", "updates",
                 "Automatic security updates are configured", "medium",
                 "pass" if (auto_apt or dnf_auto) else "warn",
                 "unattended-upgrades enabled" if auto_apt else
                 "dnf-automatic configuration found" if dnf_auto else
                 "no unattended-upgrades/dnf-automatic configuration found",
                 "Enable unattended security updates or a documented patch schedule.")

        auditd = self.exists("etc/audit/auditd.conf") or self.exists("etc/audit/rules.d")
        self.add("logging.auditd", "logging", "Linux audit daemon is configured",
                 "medium", "pass" if auditd else "warn",
                 "auditd configuration found" if auditd else "no auditd configuration found",
                 "Install and enable auditd with rules for identity, sudo and time changes.")
        journald = self.read("etc/systemd/journald.conf") or ""
        persistent = bool(re.search(r"(?im)^\s*Storage\s*=\s*persistent", journald))
        rsyslog = self.exists("etc/rsyslog.conf") or self.exists("etc/rsyslog.d")
        self.add("logging.persistence", "logging",
                 "System logs are persistent (journald/rsyslog)", "low",
                 "pass" if (persistent or rsyslog) else "warn",
                 "persistent journald" if persistent else
                 "rsyslog configuration found" if rsyslog else
                 "no persistent journald or rsyslog configuration found",
                 "Set Storage=persistent in journald.conf or forward logs with rsyslog.")
        logrotate = self.exists("etc/logrotate.conf")
        self.add("logging.logrotate", "logging", "Log rotation is configured", "info",
                 "pass" if logrotate else "warn",
                 "etc/logrotate.conf found" if logrotate else "etc/logrotate.conf not found",
                 "Install logrotate so logs cannot fill the disk.")

        time_sync = (
            self.exists("etc/chrony/chrony.conf") or self.exists("etc/chrony.conf")
            or self.exists("etc/systemd/timesyncd.conf") or self.exists("etc/ntp.conf")
        )
        self.add("time.synchronisation", "time",
                 "Time synchronisation is configured (chrony/timesyncd/NTP)", "low",
                 "pass" if time_sync else "warn",
                 "time-sync configuration found" if time_sync else "no chrony/timesyncd/NTP configuration found",
                 "Enable chrony or systemd-timesyncd; accurate time matters for logs and TLS.")

        grub_text = ""
        for relative in ("etc/grub.d/40_custom", "boot/grub/grub.cfg", "boot/grub2/grub.cfg"):
            text = self.read(relative)
            if text:
                grub_text += text
        if grub_text:
            has_password = "password_pbkdf2" in grub_text or "set superusers" in grub_text
            self.add("boot.grub-password", "boot",
                     "GRUB bootloader password is configured", "low",
                     "pass" if has_password else "warn",
                     "GRUB superuser/password entry found" if has_password else "no GRUB password entry found",
                     "Set a GRUB superuser password on hosts with console access.")

    # -- orchestration --------------------------------------------------------
    CATEGORIES = {
        "ssh": "check_ssh",
        "accounts": "check_accounts",
        "sudo": "check_sudo_and_pam",
        "pam": "check_sudo_and_pam",
        "files": "check_file_permissions",
        "kernel": "check_kernel",
        "mounts": "check_mounts",
        "services": "check_services_and_firewall",
        "firewall": "check_services_and_firewall",
        "updates": "check_updates_logging_time",
        "logging": "check_updates_logging_time",
        "time": "check_updates_logging_time",
        "boot": "check_updates_logging_time",
    }

    def run(self, categories: set[str] | None = None) -> list[Finding]:
        methods: list[str] = []
        for category, method in self.CATEGORIES.items():
            if categories and category not in categories:
                continue
            if method not in methods:
                methods.append(method)
        for method in methods:
            getattr(self, method)()
        if categories:
            self.findings = [f for f in self.findings if f.category in categories]
        return self.findings


def score(findings: list[Finding]) -> dict:
    """Weighted score: pass=full, warn=half, fail=none; info/na excluded."""
    earned = possible = 0.0
    counts = {status: 0 for status in STATUSES}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.status] += 1
        if finding.status in ("fail", "warn"):
            by_severity[finding.severity] += 1
        weight = SEVERITY_WEIGHT[finding.severity]
        if finding.status in ("info", "na") or weight == 0:
            continue
        possible += weight
        if finding.status == "pass":
            earned += weight
        elif finding.status == "warn":
            earned += weight / 2
    percent = round(100 * earned / possible, 1) if possible else 100.0
    grade = ("A" if percent >= 90 else "B" if percent >= 80 else
             "C" if percent >= 70 else "D" if percent >= 60 else "F")
    return {"percent": percent, "grade": grade, "counts": counts,
            "open_by_severity": by_severity, "total": len(findings)}


def compare_baseline(current: list[Finding], baseline: dict) -> dict:
    """Diff current findings against a previous JSON report."""
    old = {f["id"]: f for f in baseline.get("findings", [])}
    new = {f.id: f for f in current}
    regressions, resolved, new_findings = [], [], []
    rank = {"pass": 0, "info": 0, "na": 0, "warn": 1, "fail": 2}
    for fid, finding in sorted(new.items()):
        if fid not in old:
            new_findings.append(fid)
        elif rank[finding.status] > rank.get(old[fid].get("status", "pass"), 0):
            regressions.append({"id": fid, "from": old[fid].get("status"),
                                "to": finding.status, "severity": finding.severity})
        elif rank[finding.status] < rank.get(old[fid].get("status", "pass"), 0):
            resolved.append({"id": fid, "from": old[fid].get("status"),
                             "to": finding.status})
    old_score = (baseline.get("score") or {}).get("percent")
    return {"regressions": regressions, "resolved": resolved,
            "new_check_ids": new_findings,
            "removed_check_ids": sorted(set(old) - set(new)),
            "baseline_percent": old_score}


def build_report(findings: list[Finding], root: Path,
                 baseline: dict | None = None) -> dict:
    report = {
        "tool": "linux-hardening-auditor",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "read_only": True,
        "score": score(findings),
        "findings": [asdict(f) for f in findings],
    }
    if baseline is not None:
        diff = compare_baseline(findings, baseline)
        if diff["baseline_percent"] is not None:
            diff["score_delta"] = round(
                report["score"]["percent"] - diff["baseline_percent"], 1)
        report["baseline_diff"] = diff
    return report


def render_html(report: dict) -> str:
    esc = html.escape
    s = report["score"]
    rows = []
    for f in report["findings"]:
        rows.append(
            f'<tr class="status-{esc(f["status"])}">'
            f'<td>{esc(f["category"])}</td><td>{esc(f["title"])}'
            f'<div class="evidence">{esc(f["evidence"])}</div>'
            f'<div class="fix">{esc(f["remediation"])}</div></td>'
            f'<td>{esc(f["severity"])}</td><td>{esc(f["status"].upper())}</td></tr>'
        )
    diff_html = ""
    diff = report.get("baseline_diff")
    if diff:
        diff_html = (
            f'<p>Baseline: {esc(str(diff.get("baseline_percent")))}% '
            f'(delta {esc(str(diff.get("score_delta", "n/a")))}), '
            f'{len(diff["regressions"])} regression(s), '
            f'{len(diff["resolved"])} resolved.</p>'
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Linux Hardening Auditor report</title>
<style>
body{{background:#0b1110;color:#d7e6df;font-family:system-ui,sans-serif;margin:2rem}}
h1{{color:#2ee6a8}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #1f3a33;padding:.55rem;vertical-align:top;text-align:left}}
.status-fail td:last-child{{color:#ff7a7a;font-weight:700}}
.status-warn td:last-child{{color:#ffd166;font-weight:700}}
.status-pass td:last-child{{color:#2ee6a8;font-weight:700}}
.evidence{{color:#9fc4b6;font-size:.9em;margin-top:.3rem}}
.fix{{color:#7fb3a2;font-size:.9em;margin-top:.2rem}}
.score{{font-size:2.2rem;color:#2ee6a8}}
</style></head><body>
<h1>Linux Hardening Auditor</h1>
<p>Read-only audit of <code>{esc(report["root"])}</code> at {esc(report["generated_at"])}.
Secret values are redacted from evidence.</p>
<p class="score">{s["percent"]}% &middot; grade {esc(s["grade"])}</p>
<p>{s["total"]} checks &middot; {s["counts"]["pass"]} pass &middot;
{s["counts"]["warn"]} warn &middot; {s["counts"]["fail"]} fail &middot;
{s["counts"]["na"]} not applicable</p>
{diff_html}
<table><thead><tr><th>Category</th><th>Check / evidence / remediation</th>
<th>Severity</th><th>Status</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p>Copyright &copy; 2027 Mehdi Torkaman Pari. All rights reserved.</p>
</body></html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Linux hardening auditor (host or offline snapshot).")
    parser.add_argument("--root", default="/",
                        help="root filesystem to audit (default: / ; use a snapshot path for offline audits)")
    parser.add_argument("--json", metavar="PATH", help="write JSON report to PATH")
    parser.add_argument("--html", metavar="PATH", help="write HTML report to PATH")
    parser.add_argument("--baseline", metavar="PATH",
                        help="previous JSON report to diff against (regressions/resolved/score delta)")
    parser.add_argument("--checks", metavar="LIST",
                        help="comma-separated categories: " + ",".join(sorted(Auditor.CATEGORIES)))
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high",
                        help="exit 2 if a failed check is at least this severe (default: high)")
    parser.add_argument("--quiet", action="store_true", help="only print the score line")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args(argv)

    categories = None
    if args.checks:
        categories = {c.strip().lower() for c in args.checks.split(",") if c.strip()}
        unknown = categories - set(Auditor.CATEGORIES)
        if unknown:
            parser.error(f"unknown categories: {', '.join(sorted(unknown))}")

    root = Path(args.root)
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 1

    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read baseline: {exc}", file=sys.stderr)
            return 1

    findings = Auditor(root=root).run(categories)
    report = build_report(findings, root, baseline)
    s = report["score"]

    if not args.quiet:
        for f in findings:
            if f.status in ("fail", "warn"):
                print(f"[{f.status.upper():4}] {f.severity:8} {f.id}: {f.title}")
                if f.evidence:
                    print(f"       evidence: {f.evidence}")
                if f.remediation:
                    print(f"       fix: {f.remediation}")
    print(f"Score: {s['percent']}% (grade {s['grade']}) — "
          f"{s['counts']['pass']} pass, {s['counts']['warn']} warn, "
          f"{s['counts']['fail']} fail, {s['counts']['na']} n/a "
          f"of {s['total']} checks")
    diff = report.get("baseline_diff")
    if diff:
        print(f"Baseline diff: {len(diff['regressions'])} regression(s), "
              f"{len(diff['resolved'])} resolved, "
              f"score delta {diff.get('score_delta', 'n/a')}")

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n")
    if args.html:
        Path(args.html).write_text(render_html(report))

    threshold = SEVERITIES.index(args.fail_on)
    worst = max((SEVERITIES.index(f.severity) for f in findings
                 if f.status == "fail"), default=-1)
    return 2 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
