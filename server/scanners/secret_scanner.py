import re
import os
import logging

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)

SECRET_PATTERNS: list[dict] = [
    {
        "id": "AWS_KEY",
        "type": "aws_access_key",
        "severity": "critical",
        "pattern": r"(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})",
        "description": "AWS Access Key ID detected — may expose cloud infrastructure",
        "recommendation": "Revoke the key in AWS IAM and rotate. Use IAM roles or environment variables instead of hardcoding.",
    },
    {
        "id": "AWS_SECRET",
        "type": "aws_secret_key",
        "severity": "critical",
        "pattern": r"(?i)aws[_-]?(?:secret|private)[_-]?(?:access[_-]?)?key\s*[=:]\s*[\"'][A-Za-z0-9\/+=]{40}[\"']",
        "description": "AWS Secret Access Key detected",
        "recommendation": "Rotate the key immediately. Use AWS Secrets Manager or IAM roles.",
    },
    {
        "id": "GCP_KEY",
        "type": "gcp_key",
        "severity": "critical",
        "pattern": r"-----BEGIN\s+(?:GCP\s+|GOOGLE\s+)?PRIVATE\s+KEY-----",
        "description": "Google Cloud Platform private key detected",
        "recommendation": "Remove the key from source. Use Workload Identity Federation or environment variables.",
    },
    {
        "id": "GITHUB_TOKEN",
        "type": "github_token",
        "severity": "critical",
        "pattern": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",
        "description": "GitHub token detected — may expose repositories and CI/CD",
        "recommendation": "Revoke the token on GitHub. Use GitHub Actions secrets or environment variables.",
    },
    {
        "id": "SLACK_TOKEN",
        "type": "slack_token",
        "severity": "high",
        "pattern": r"xox[baprs]-[0-9A-Za-z-]{10,}",
        "description": "Slack API token detected — may expose messages and channels",
        "recommendation": "Revoke the token in Slack API settings. Use Slack app-level tokens with minimal scopes.",
    },
    {
        "id": "JWT_TOKEN",
        "type": "jwt_token",
        "severity": "high",
        "pattern": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "description": "JWT token detected in source code — may grant authenticated access",
        "recommendation": "Rotate the token. Store secrets in environment variables or a secrets manager.",
    },
    {
        "id": "PRIVATE_KEY",
        "type": "private_key",
        "severity": "critical",
        "pattern": r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----",
        "description": "Private cryptographic key detected — full key exposure",
        "recommendation": "Revoke and reissue the key immediately. Never store private keys in source code.",
    },
    {
        "id": "DB_CONNECTION_STRING",
        "type": "database_url",
        "severity": "critical",
        "pattern": r"(?:postgres(?:ql)?|mysql|mongodb|redis|rediss)://[^\s\"']+:[^\s\"']+@",
        "description": "Database connection string with embedded credentials",
        "recommendation": "Use environment variables for database credentials. Never hardcode connection strings with passwords.",
    },
    {
        "id": "PASSWORD",
        "type": "hardcoded_password",
        "severity": "high",
        "pattern": r"(?i)(?:password|passwd|pwd)\s*[=:]\s*[\"'][^\"'\s]{6,}[\"']",
        "description": "Possible hardcoded password",
        "recommendation": "Move passwords to environment variables. Use a secrets manager for production deployments.",
    },
    {
        "id": "API_KEY_GENERIC",
        "type": "api_key",
        "severity": "high",
        "pattern": r"(?i)(?:api[_-]?key|apikey|api[_-]?secret|token)\s*[=:]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']",
        "description": "Possible API key or token detected",
        "recommendation": "Verify if this is a credential. If so, store it in environment variables and rotate if necessary.",
    },
    {
        "id": "NPM_TOKEN",
        "type": "npm_token",
        "severity": "high",
        "pattern": r"npm_[A-Za-z0-9]{36,}",
        "description": "npm access token detected",
        "recommendation": "Revoke the token on npmjs.com. Use npm token rotation and environment variables.",
    },
    {
        "id": "DOCKER_CONFIG",
        "type": "docker_config",
        "severity": "high",
        "pattern": r"\"auths\":\s*\{[^}]*\"auth\":\s*\"[^\"]+\"",
        "description": "Docker registry credentials found (config.json auth)",
        "recommendation": "Use docker login with credential helpers. Never commit config.json with auth tokens.",
    },
    {
        "id": "HEROKU_API",
        "type": "heroku_api",
        "severity": "high",
        "pattern": r"(?:heroku[a-z]*[_-]?[a-z]*\s*[=:]\s*[\"']|HRKU-)[A-Za-z0-9-]{20,}",
        "description": "Heroku API key detected",
        "recommendation": "Rotate the key. Use Heroku environment config vars instead.",
    },
    {
        "id": "TELGRAM_TOKEN",
        "type": "telegram_token",
        "severity": "high",
        "pattern": r"[0-9]{8,10}:[A-Za-z0-9_-]{35,}",
        "description": "Possible Telegram Bot API token detected",
        "recommendation": "Revoke the token via BotFather. Use environment variables for configuration.",
    },
    {
        "id": "SLACK_WEBHOOK",
        "type": "slack_webhook",
        "severity": "high",
        "pattern": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
        "description": "Slack webhook URL detected — may allow message posting",
        "recommendation": "Rotate the webhook URL. Store it as an environment variable.",
    },
]


class SecretScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "secret_scanner"

    def scan(self, target: str) -> ScanResult:
        if os.path.isdir(target):
            return self._scan_directory(target)
        if os.path.isfile(target):
            return self._scan_file(target)
        return self._scan_text(target)

    def _scan_directory(self, path: str) -> ScanResult:
        all_vulns = []
        file_count = 0
        for root, _dirs, files in os.walk(path):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, errors="ignore") as f:
                        content = f.read()
                    vulns = self._find_secrets(content, fpath)
                    if vulns:
                        all_vulns.extend(vulns)
                        file_count += 1
                except Exception as e:
                    logger.warning(f"Could not read {fpath}: {e}")

        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=all_vulns,
            summary={"files_scanned": file_count, "vulnerabilities_found": len(all_vulns)},
        )

    def _scan_file(self, path: str) -> ScanResult:
        with open(path, errors="ignore") as f:
            content = f.read()
        vulns = self._find_secrets(content, path)
        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=vulns,
            summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
        )

    def _scan_text(self, code: str) -> ScanResult:
        vulns = self._find_secrets(code, "<inline>")
        return ScanResult(
            tool=self.name,
            target="inline_code",
            vulnerabilities=vulns,
            summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
        )

    def _find_secrets(self, content: str, source: str) -> list[Vulnerability]:
        vulns = []
        seen = set()

        for pattern_def in SECRET_PATTERNS:
            for match in re.finditer(pattern_def["pattern"], content):
                lineno = content[: match.start()].count("\n") + 1
                line_start = content.rfind("\n", 0, match.start()) + 1
                line_end = content.find("\n", match.start())
                if line_end == -1:
                    line_end = len(content)
                context = content[line_start:line_end].strip()

                dedup_key = (pattern_def["id"], source, lineno)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    vulns.append(Vulnerability(
                        type=pattern_def["type"],
                        severity=pattern_def["severity"],
                        file=source,
                        line=lineno,
                        description=pattern_def["description"],
                        code=context[:200],
                        recommendation=pattern_def["recommendation"],
                    ))

        return vulns
