"""Tests for Linux Hardening Auditor using synthetic root filesystems.

No real host files are read and no real credentials appear anywhere:
password fields below are placeholders, not hashes of real passwords.
"""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from linux_hardening_auditor import (  # noqa: E402
    Auditor,
    Finding,
    build_report,
    compare_baseline,
    main,
    redact,
    render_html,
    score,
)


def write(root: Path, relative: str, text: str, mode: int | None = None) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if mode is not None:
        os.chmod(path, mode)


def make_root(hardened: bool) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    if hardened:
        write(root, "etc/ssh/sshd_config",
              "Include /etc/ssh/sshd_config.d/*.conf\n"
              "PermitRootLogin yes\n"  # overridden by include below (first wins)
              "PasswordAuthentication no\nPermitEmptyPasswords no\n"
              "PubkeyAuthentication yes\nX11Forwarding no\n"
              "AllowTcpForwarding no\nHostbasedAuthentication no\n"
              "IgnoreRhosts yes\nMaxAuthTries 3\nLoginGraceTime 30\n"
              "MaxSessions 2\n", 0o600)
        write(root, "etc/ssh/sshd_config.d/10-hardening.conf",
              "PermitRootLogin no\n", 0o600)
        write(root, "etc/ssh/ssh_host_ed25519_key", "placeholder-not-a-key\n", 0o600)
        write(root, "etc/passwd",
              "root:x:0:0:root:/root:/bin/bash\n"
              "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
              "operator:x:1000:1000:Operator:/home/operator:/bin/bash\n", 0o644)
        write(root, "etc/group", "root:x:0:\n", 0o644)
        write(root, "etc/shadow",
              "root:!:19000:0:99999:7:::\noperator:$y$placeholder:19000:0:99999:7:::\n",
              0o640)
        write(root, "etc/gshadow", "root:*::\n", 0o640)
        write(root, "etc/login.defs", "PASS_MAX_DAYS 180\nPASS_WARN_AGE 14\nUMASK 027\n")
        write(root, "etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", 0o440)
        write(root, "etc/pam.d/common-password",
              "password requisite pam_pwquality.so retry=3\n"
              "auth required pam_faillock.so deny=5\n")
        write(root, "etc/sysctl.d/99-hardening.conf",
              "net.ipv4.ip_forward = 0\nnet.ipv4.conf.all.rp_filter = 1\n"
              "net.ipv4.tcp_syncookies = 1\nnet.ipv4.conf.all.accept_redirects = 0\n"
              "net.ipv4.conf.all.send_redirects = 0\n"
              "net.ipv4.icmp_echo_ignore_broadcasts = 1\n"
              "net.ipv6.conf.all.accept_redirects = 0\n"
              "kernel.dmesg_restrict = 1\nkernel.kptr_restrict = 2\n"
              "kernel.yama.ptrace_scope = 1\nkernel.randomize_va_space = 2\n"
              "fs.suid_dumpable = 0\nfs.protected_hardlinks = 1\n"
              "fs.protected_symlinks = 1\nkernel.unprivileged_bpf_disabled = 1\n")
        write(root, "etc/modprobe.d/disable.conf",
              "".join(f"install {m} /bin/false\n" for m in
                      ("dccp", "sctp", "rds", "tipc", "usb-storage", "cramfs",
                       "freevxfs", "jffs2", "hfs", "hfsplus", "udf")))
        write(root, "etc/fstab",
              "UUID=example / ext4 defaults 0 1\n"
              "tmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n"
              "tmpfs /var/tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n"
              "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n"
              "UUID=example-home /home ext4 defaults,nodev 0 2\n")
        write(root, "etc/ufw/ufw.conf", "ENABLED=yes\n")
        write(root, "etc/fail2ban/jail.local", "[sshd]\nenabled = true\n")
        write(root, "etc/apt/apt.conf.d/20auto-upgrades",
              'APT::Periodic::Unattended-Upgrade "1";\n')
        write(root, "etc/audit/auditd.conf", "log_file = /var/log/audit/audit.log\n")
        write(root, "etc/systemd/journald.conf", "[Journal]\nStorage=persistent\n")
        write(root, "etc/logrotate.conf", "weekly\n")
        write(root, "etc/chrony/chrony.conf", "pool pool.example.invalid iburst\n")
        write(root, "boot/grub/grub.cfg",
              "set superusers=\"admin\"\npassword_pbkdf2 admin placeholder\n", 0o600)
        for cron in ("cron.d", "cron.daily", "cron.hourly", "cron.weekly", "cron.monthly"):
            (root / "etc" / cron).mkdir(parents=True, exist_ok=True)
            os.chmod(root / "etc" / cron, 0o700)
    else:
        write(root, "etc/ssh/sshd_config",
              "PermitRootLogin yes\nPasswordAuthentication yes\n"
              "PermitEmptyPasswords yes\nX11Forwarding yes\n"
              "MaxAuthTries 10\nCiphers 3des-cbc,aes256-ctr\n", 0o644)
        write(root, "etc/ssh/ssh_host_rsa_key", "placeholder-not-a-key\n", 0o644)
        write(root, "etc/passwd",
              "root:x:0:0:root:/root:/bin/bash\n"
              "backdoor:x:0:0::/root:/bin/bash\n"
              "daemon:x:1:1:daemon:/usr/sbin:/bin/bash\n"
              "operator:x:1000:1000:Operator:/home/operator:/bin/bash\n", 0o666)
        write(root, "etc/shadow",
              "root::19000:0:99999:7:::\noperator:$1$placeholder:19000:0:99999:7:::\n",
              0o644)
        write(root, "etc/login.defs", "PASS_MAX_DAYS 99999\nUMASK 022\n")
        write(root, "etc/sudoers", "operator ALL=(ALL) NOPASSWD: ALL\n", 0o666)
        write(root, "etc/sysctl.conf",
              "net.ipv4.ip_forward = 1\nkernel.randomize_va_space = 0\n")
        write(root, "etc/fstab", "UUID=example / ext4 defaults 0 1\n")
        write(root, "etc/world-writable.conf", "x\n", 0o666)
        (root / "etc/systemd/system/multi-user.target.wants").mkdir(parents=True)
        write(root, "etc/systemd/system/multi-user.target.wants/telnet.service",
              "[Unit]\nDescription=example\n")
    return tmp


def by_id(findings):
    return {f.id: f for f in findings}


class HardenedRootTest(unittest.TestCase):
    def test_hardened_snapshot_scores_high_with_no_failures(self):
        with make_root(hardened=True) as root:
            findings = Auditor(root=Path(root)).run()
            result = score(findings)
            self.assertEqual(result["counts"]["fail"], 0, [
                (f.id, f.evidence) for f in findings if f.status == "fail"])
            self.assertGreaterEqual(result["percent"], 90)
            self.assertEqual(result["grade"], "A")

    def test_sshd_include_first_value_wins(self):
        with make_root(hardened=True) as root:
            findings = by_id(Auditor(root=Path(root)).run({"ssh"}))
            self.assertEqual(findings["ssh.permitrootlogin"].status, "pass")
            self.assertIn("no", findings["ssh.permitrootlogin"].evidence)


class WeakRootTest(unittest.TestCase):
    def test_weak_snapshot_flags_critical_problems(self):
        with make_root(hardened=False) as root:
            findings = by_id(Auditor(root=Path(root)).run())
            for check_id in ("ssh.permitrootlogin", "ssh.passwordauthentication",
                             "ssh.permitemptypasswords", "ssh.weak-crypto",
                             "ssh.host-key-permissions", "accounts.uid0",
                             "accounts.empty-passwords", "files.etc-shadow",
                             "files.world-writable", "kernel.kernel.randomize_va_space",
                             "firewall.present"):
                self.assertEqual(findings[check_id].status, "fail", check_id)
            self.assertEqual(findings["sudo.nopasswd"].status, "warn")
            self.assertEqual(findings["services.risky-enabled"].status, "warn")
            self.assertLess(score(list(findings.values()))["percent"], 60)


class ReportTest(unittest.TestCase):
    def test_redaction_removes_hashes_and_secrets(self):
        text = redact("operator:$y$j9T$abcdefghijklmnop password=hunter2 token: abc")
        self.assertNotIn("hunter2", text)
        self.assertNotIn("j9T", text)
        finding = Finding("x.y", "ssh", "t", "high", "fail",
                          "secret=do-not-print", "fix")
        self.assertNotIn("do-not-print", finding.evidence)

    def test_baseline_diff_reports_regression_and_resolution(self):
        baseline = {"score": {"percent": 80.0}, "findings": [
            {"id": "ssh.permitrootlogin", "status": "pass"},
            {"id": "firewall.present", "status": "fail"},
        ]}
        current = [
            Finding("ssh.permitrootlogin", "ssh", "t", "high", "fail"),
            Finding("firewall.present", "firewall", "t", "high", "pass"),
        ]
        diff = compare_baseline(current, baseline)
        self.assertEqual([r["id"] for r in diff["regressions"]],
                         ["ssh.permitrootlogin"])
        self.assertEqual([r["id"] for r in diff["resolved"]], ["firewall.present"])

    def test_html_report_escapes_evidence(self):
        report = build_report(
            [Finding("x.y", "ssh", "<script>alert(1)</script>", "high", "fail",
                     "<b>evidence</b>", "fix")], Path("/example"))
        page = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_cli_json_html_and_exit_code(self):
        with make_root(hardened=False) as root, tempfile.TemporaryDirectory() as out:
            json_path = Path(out) / "report.json"
            html_path = Path(out) / "report.html"
            code = main(["--root", root, "--json", str(json_path),
                         "--html", str(html_path), "--quiet"])
            self.assertEqual(code, 2)  # high-severity failures present
            report = json.loads(json_path.read_text())
            self.assertTrue(report["read_only"])
            self.assertGreater(report["score"]["total"], 30)
            self.assertIn("Linux Hardening Auditor", html_path.read_text())
            # Baseline round-trip: identical snapshot => no regressions.
            code = main(["--root", root, "--baseline", str(json_path),
                         "--quiet", "--fail-on", "critical"])
            self.assertEqual(code, 2)

    def test_category_filter(self):
        with make_root(hardened=True) as root:
            findings = Auditor(root=Path(root)).run({"kernel"})
            self.assertTrue(findings)
            self.assertTrue(all(f.category == "kernel" for f in findings))


if __name__ == "__main__":
    unittest.main()
