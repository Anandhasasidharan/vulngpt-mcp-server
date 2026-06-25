import subprocess
import tempfile
import os
import json
import logging
import re

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)


class BanditCodeScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "bandit"

    def scan(self, target: str) -> ScanResult:
        if os.path.isfile(target):
            return self._scan_file(target)
        if os.path.isdir(target):
            return self._scan_directory(target)
        return self._scan_text(target)

    def _run_bandit(self, paths: list[str]) -> list[Vulnerability]:
        try:
            result = subprocess.run(
                ["bandit", "-f", "json", "-q"] + paths,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode not in (0, 1):
                logger.warning(f"bandit exited with code {result.returncode}: {result.stderr}")
                return []

            report = json.loads(result.stdout)
            vulns = []
            for issue in report.get("results", []):
                vulns.append(Vulnerability(
                    type=issue.get("test_name", "Unknown"),
                    severity=issue.get("issue_severity", "medium").capitalize(),
                    file=issue.get("filename"),
                    line=issue.get("line_number"),
                    description=issue.get("issue_text", ""),
                    code=issue.get("code", ""),
                    recommendation=issue.get("more_info", ""),
                ))
            return vulns
        except FileNotFoundError:
            logger.warning("bandit not installed, falling back to regex scanner")
            return self._regex_fallback(paths[0] if paths else target)
        except subprocess.TimeoutExpired:
            logger.error("bandit scan timed out")
            return []
        except json.JSONDecodeError:
            logger.error("failed to parse bandit output")
            return []

    def _scan_file(self, path: str) -> ScanResult:
        vulns = self._run_bandit([path])
        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=vulns,
            summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
        )

    def _scan_directory(self, path: str) -> ScanResult:
        vulns = self._run_bandit([path])
        py_files = sum(1 for f in os.listdir(path) if f.endswith(".py")) if os.path.isdir(path) else 1
        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=vulns,
            summary={"files_scanned": py_files, "vulnerabilities_found": len(vulns)},
        )

    def _scan_text(self, code: str) -> ScanResult:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(code)
            tmp_path = f.name
        try:
            vulns = self._run_bandit([tmp_path])
            return ScanResult(
                tool=self.name,
                target="inline_code",
                vulnerabilities=vulns,
                summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
            )
        finally:
            os.unlink(tmp_path)

    def _regex_fallback(self, target: str) -> list[Vulnerability]:
        content = ""
        if os.path.isfile(target):
            with open(target) as f:
                content = f.read()
        elif os.path.isdir(target):
            return []
        else:
            content = target

        vulns = []
        patterns = [
            ("eval_usage", "eval\\(", "high",
             "Use of eval() can lead to code injection attacks",
             "Replace eval() with safer alternatives like ast.literal_eval()"),
            ("exec_usage", "exec\\(", "high",
             "Use of exec() allows arbitrary code execution",
             "Avoid exec() — use a restricted execution environment"),
            ("subprocess_shell", "subprocess\\.(call|Popen|run)\\(.*shell=True", "high",
             "Shell=True allows shell injection via arguments",
             "Use shell=False (default) and pass args as a list"),
            ("pickle_usage", "pickle\\.(loads|load)\\(", "medium",
             "Pickle can execute arbitrary code during deserialization",
             "Use a safe serialization format like JSON"),
            ("request_without_timeout", "requests\\.(get|post|put|delete)\\([^)]*?(?!timeout)", "medium",
             "HTTP request without timeout may hang indefinitely",
             "Add a timeout parameter: timeout=30"),
            ("sql_injection", '(".*"\\s*\\+\\s*|f"|format\\(.*(?:user|input|name))', "high",
             "Possible SQL injection via string formatting",
             "Use parameterized queries / prepared statements"),
            ("hardcoded_password", "password\\s*=\\s*['\"][^'\"]+['\"]", "medium",
             "Hardcoded password detected",
             "Store secrets in environment variables or a vault"),
            ("assert_usage", "assert ", "low",
             "assert statements are removed when Python is optimized (-O)",
             "Use proper if/raise guards instead of assert"),
            ("yaml_load", "yaml\\.load\\(", "high",
             "yaml.load() can deserialize arbitrary Python objects",
             "Use yaml.safe_load() instead"),
            ("jinja_autoescape", "jinja2\\.Environment\\([^)]*autoescape\\s*=\\s*False", "medium",
             "Autoescape disabled — XSS risk in Jinja2 templates",
             "Enable autoescape=True in Jinja2 Environment"),
        ]

        for i, line in enumerate(content.split("\n"), 1):
            for name, pattern, severity, desc, rec in patterns:
                if re.search(pattern, line):
                    vulns.append(Vulnerability(
                        type=name,
                        severity=severity.capitalize(),
                        line=i,
                        description=desc,
                        code=line.strip(),
                        recommendation=rec,
                    ))
        return vulns
