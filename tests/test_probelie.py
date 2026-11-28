import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from probelie.core import Probe, analyze, parse_dockerfile, parse_yaml_probes, scan
from probelie.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
EX = os.path.join(os.path.dirname(HERE), "examples")


def rules_shell(cmd):
    return sorted({f["rule"] for f in analyze(Probe("x", 1, "t", "shell", cmd=cmd))})


def rules_exec(argv):
    return sorted({f["rule"] for f in analyze(Probe("x", 1, "t", "exec", argv=argv))})


class ShellRules(unittest.TestCase):
    def test_good_curl(self):
        self.assertEqual(rules_shell("curl -fsS http://localhost/ || exit 1"), [])

    def test_curl_no_fail(self):
        self.assertEqual(rules_shell("curl http://localhost/health || exit 1"), ["PL002"])

    def test_curl_long_fail_flag(self):
        self.assertEqual(rules_shell("curl --fail-with-body -s http://x/"), [])

    def test_curl_piped_to_grep_ok(self):
        self.assertEqual(rules_shell("curl -s http://x/health | grep -q ok"), [])

    def test_or_true(self):
        self.assertIn("PL001", rules_shell("redis-cli ping || true"))

    def test_semicolon_exit0(self):
        self.assertIn("PL001", rules_shell("pg_isready; exit 0"))

    def test_or_exit1_fine(self):
        self.assertEqual(rules_shell("pg_isready -U postgres || exit 1"), [])

    def test_trivial(self):
        self.assertEqual(rules_shell("echo ok"), ["PL004"])
        self.assertEqual(rules_shell("true"), ["PL004"])
        self.assertEqual(rules_shell("exit 0"), ["PL004"])

    def test_pipe_cat(self):
        self.assertEqual(rules_shell("wget -qO- http://x/ | cat"), ["PL003"])

    def test_pipefail_suppresses(self):
        self.assertEqual(rules_shell("set -o pipefail; wget -qO- http://x/ | cat"), [])

    def test_ps_grep(self):
        self.assertEqual(rules_shell("ps aux | grep nginx"), ["PL005"])

    def test_ps_grep_bracket_trick(self):
        self.assertEqual(rules_shell("ps aux | grep [n]ginx"), [])

    def test_ps_grep_v_grep(self):
        self.assertEqual(rules_shell("ps aux | grep -v grep | grep nginx"), [])

    def test_shallow(self):
        self.assertEqual(rules_shell("nc -z localhost 5432"), ["PL007"])
        self.assertEqual(rules_shell("test -f /tmp/ready"), ["PL007"])

    def test_timeout_wrapper(self):
        self.assertEqual(rules_shell("timeout 5 curl http://x/"), ["PL002"])


class ExecRules(unittest.TestCase):
    def test_exec_ops(self):
        self.assertEqual(rules_exec(["CMD", "pg_isready", "||", "exit", "1"]), ["PL010"])

    def test_exec_single_string(self):
        self.assertEqual(rules_exec(["CMD", "curl -f http://x"]), ["PL009"])

    def test_exec_shell_wrapper(self):
        self.assertEqual(rules_exec(["CMD", "sh", "-c", "curl -s x; exit 0"]), ["PL001", "PL002"])

    def test_cmd_shell(self):
        self.assertEqual(rules_exec(["CMD-SHELL", "curl -f http://x || exit 1"]), [])

    def test_exec_clean(self):
        self.assertEqual(rules_exec(["CMD", "pg_isready", "-U", "postgres"]), [])

    def test_none(self):
        self.assertEqual(rules_exec(["NONE"]), ["PL006"])


class Parsers(unittest.TestCase):
    def test_dockerfile_continuation_and_forms(self):
        text = ("FROM x\nHEALTHCHECK --interval=5s \\\n  CMD curl -f http://x/ || exit 1\n"
                "HEALTHCHECK CMD [\"/bin/check\", \"--deep\"]\nHEALTHCHECK NONE\n")
        ps = parse_dockerfile("Dockerfile", text)
        self.assertEqual([p.form for p in ps], ["shell", "exec", "none"])
        self.assertEqual(ps[0].line, 2)
        self.assertEqual(ps[1].argv, ["CMD", "/bin/check", "--deep"])

    def test_compose_block_list(self):
        text = ("services:\n  a:\n    healthcheck:\n      test:\n        - CMD\n        - curl\n"
                "        - http://x\n")
        ps = parse_yaml_probes("c.yml", text)
        self.assertEqual(ps[0].argv, ["CMD", "curl", "http://x"])
        self.assertEqual(rules_exec(ps[0].argv), ["PL002"])

    def test_k8s_block_command(self):
        with open(os.path.join(EX, "deployment.yaml")) as fh:
            ps = parse_yaml_probes("d.yaml", fh.read())
        self.assertEqual([p.kind for p in ps], ["k8s:livenessProbe", "k8s:readinessProbe", "k8s:startupProbe"])
        self.assertEqual(ps[0].argv, ["CMD", "sh", "-c", "ps aux | grep gunicorn"])

    def test_examples_scan(self):
        probes, findings = scan([EX])
        self.assertEqual(len(probes), 10)
        rules = {f["rule"] for f in findings}
        self.assertTrue({"PL001", "PL002", "PL003", "PL005", "PL006", "PL009", "PL010"} <= rules)
        good = [f for f in findings if f["path"].endswith("Dockerfile.good")]
        self.assertEqual(good, [])


class Cli(unittest.TestCase):
    def run_cli(self, args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(args)
        return code, buf.getvalue()

    def test_json_and_fail_on(self):
        code, out = self.run_cli([EX, "--format", "json", "--fail-on", "high"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["probes"], 10)

    def test_fail_on_clean(self):
        code, out = self.run_cli([os.path.join(EX, "Dockerfile.good"), "--fail-on", "low"])
        self.assertEqual(code, 0)

    def test_md(self):
        code, out = self.run_cli([EX, "--format", "md"])
        self.assertIn("| Location |", out)

    def test_ignore(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "Dockerfile")
            with open(p, "w") as fh:
                fh.write("FROM x\nHEALTHCHECK CMD curl http://x/\n")
            code, _ = self.run_cli([p, "--ignore", "PL002", "--fail-on", "low"])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
