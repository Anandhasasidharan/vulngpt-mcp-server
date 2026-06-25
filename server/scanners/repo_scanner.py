import subprocess
import tempfile
import os
import logging

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult
from server.scanners.code_scanner import BanditCodeScanner
from server.scanners.dep_scanner import OsvDependencyScanner
from server.scanners.mcp_vuln_scanner import McpImplementationScanner
from server.scanners.secret_scanner import SecretScanner
from server.config import GITHUB_TOKEN

logger = logging.getLogger(__name__)


class RepoScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "repo_scanner"

    def scan(self, target: str) -> ScanResult:
        repo_url = target
        repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")

        with tempfile.TemporaryDirectory(prefix="vulngpt_") as tmpdir:
            clone_path = os.path.join(tmpdir, repo_name)

            env = os.environ.copy()
            if GITHUB_TOKEN:
                repo_url = repo_url.replace("https://github.com/", f"https://x-access-token:{GITHUB_TOKEN}@github.com/")

            try:
                subprocess.run(
                    ["git", "clone", "--depth", "1", repo_url, clone_path],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=True,
                    env=env,
                )
            except subprocess.CalledProcessError as e:
                logger.error(f"git clone failed: {e.stderr}")
                return ScanResult(
                    tool=self.name,
                    target=repo_url,
                    vulnerabilities=[],
                    summary={"error": f"Failed to clone repository: {e.stderr[:200]}"},
                )
            except FileNotFoundError:
                return ScanResult(
                    tool=self.name,
                    target=repo_url,
                    vulnerabilities=[],
                    summary={"error": "git not installed on server"},
                )

            all_vulns = []

            code_scanner = BanditCodeScanner()
            code_result = code_scanner.scan(clone_path)
            all_vulns.extend(code_result.vulnerabilities)

            mcp_vuln_scanner = McpImplementationScanner()
            mcp_result = mcp_vuln_scanner.scan(clone_path)
            all_vulns.extend(mcp_result.vulnerabilities)

            secret_scanner = SecretScanner()
            secret_result = secret_scanner.scan(clone_path)
            all_vulns.extend(secret_result.vulnerabilities)

            dep_scanner = OsvDependencyScanner()
            req_path = os.path.join(clone_path, "requirements.txt")
            if os.path.exists(req_path):
                dep_result = dep_scanner.scan(req_path)
                all_vulns.extend(dep_result.vulnerabilities)

            pyproject_path = os.path.join(clone_path, "pyproject.toml")
            if os.path.exists(pyproject_path):
                dep_result = dep_scanner.scan(pyproject_path)
                all_vulns.extend(dep_result.vulnerabilities)

            return ScanResult(
                tool=self.name,
                target=repo_url,
                vulnerabilities=all_vulns,
                summary={
                    "repository": repo_name,
                    "vulnerabilities_found": len(all_vulns),
                    "scanners_run": ["bandit", "mcp_implementation", "secrets", "dependencies"],
                },
            )
