import re
import os
import logging

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)


class McpImplementationScanner(BaseScanner):
    """Scans MCP server source code for implementation vulnerabilities
    matching the actual CVE patterns documented in 2026 MCP security research.

    Detection categories:
      CMD_INJECTION  — shell=True, os.system, subprocess with string args
      PATH_TRAVERSAL — file operations without path sanitization
      SSRF           — HTTP requests without URL validation
      CODE_INJECTION — eval/exec/pickle with tainted input
      MISSING_AUTH   — tool handlers without authentication checks
      SQL_INJECTION  — string-formatted SQL queries
      INSECURE_DESERIALIZE — unsafe yaml.load / pickle.loads
    """

    VULN_PATTERNS: list[dict] = [
        # ── Command injection ──────────────────────────────────────── #
        {
            "id": "CMD001",
            "type": "command_injection",
            "severity": "critical",
            "pattern": r"os\.system\s*\(\s*[f\"']",
            "description": "os.system() with formatted string — possible command injection via user-controlled variables",
            "recommendation": "Use subprocess.run() with a list argument instead of a string. Never pass user input directly to os.system().",
            "category": "CMD_INJECTION",
        },
        {
            "id": "CMD002",
            "type": "command_injection",
            "severity": "critical",
            "pattern": r"subprocess\.(?:call|Popen|run|check_call|check_output)\s*\(.*shell\s*=\s*True",
            "description": "subprocess with shell=True — user-controlled variables can inject shell commands",
            "recommendation": "Set shell=False (the default) and pass arguments as a list: subprocess.run(['git', 'clone', repo_url])",
            "category": "CMD_INJECTION",
        },
        {
            "id": "CMD003",
            "type": "command_injection",
            "severity": "critical",
            "pattern": r"subprocess\.(?:call|Popen|run|check_call|check_output)\s*\(\s*[f\"']",
            "description": "subprocess invoked with a single formatted string — argument injection risk",
            "recommendation": "Pass command and arguments as a list: subprocess.run(['ls', '-la', user_path])",
            "category": "CMD_INJECTION",
        },
        {
            "id": "CMD004",
            "type": "command_injection",
            "severity": "high",
            "pattern": r"(?:os\.popen|commands\.getoutput|pty\.spawn)\s*\(\s*[f\"']",
            "description": "Shell execution via popen/getoutput — user input may be injected",
            "recommendation": "Replace with subprocess.run() using list arguments",
            "category": "CMD_INJECTION",
        },
        # ── Path traversal ─────────────────────────────────────────── #
        {
            "id": "PTR001",
            "type": "path_traversal",
            "severity": "high",
            "pattern": r"open\s*\(\s*[f\"'][^)]*?\+|open\s*\(\s*f[\"']",
            "description": "File open with string concatenation/f-string — user input may traverse outside intended directory",
            "recommendation": "Use os.path.basename() to strip directory components, then os.path.join() with a safe base directory. Reject paths containing '..'.",
            "category": "PATH_TRAVERSAL",
        },
        {
            "id": "PTR002",
            "type": "path_traversal",
            "severity": "high",
            "pattern": r"(?:shutil\.(?:copy|move|rmtree)|os\.(?:remove|unlink|rmdir|rename|chmod|chown))\s*\(\s*[f\"']",
            "description": "File operation with formatted string path — possible path traversal",
            "recommendation": "Sanitize the path with os.path.basename() and validate it stays within an allowed base directory",
            "category": "PATH_TRAVERSAL",
        },
        {
            "id": "PTR003",
            "type": "path_traversal",
            "severity": "medium",
            "pattern": r"Path\s*\(\s*[f\"'][^)]*?\+|Path\s*\(\s*f[\"']|Path\s*\(\s*[^)]*?\/\s*[^)]",
            "description": "pathlib.Path constructed with concatenation — possible path traversal",
            "recommendation": "Use Path.joinpath() with validated components. Apply os.path.basename() on user input before joining.",
            "category": "PATH_TRAVERSAL",
        },
        # ── SSRF ──────────────────────────────────────────────────── #
        {
            "id": "SSRF001",
            "type": "ssrf",
            "severity": "high",
            "pattern": r"requests\.(?:get|post|put|delete|patch|request)\s*\(\s*[^)]*?(?:url|uri)\s*[=:]\s*[f\"']",
            "description": "HTTP request with URL from a formatted string — possible SSRF if the URL is user-controlled",
            "recommendation": "Validate the URL against an allowlist of permitted hosts/domains. Block private IP ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).",
            "category": "SSRF",
        },
        {
            "id": "SSRF002",
            "type": "ssrf",
            "severity": "high",
            "pattern": r"(?:urllib\.(?:request|urlopen)|httpx\.(?:get|post)|aiohttp\.ClientSession)\s*\(\s*[f\"']",
            "description": "HTTP client call with a formatted string URL — possible SSRF",
            "recommendation": "Apply URL validation before making requests. Restrict to HTTPS-only where possible.",
            "category": "SSRF",
        },
        {
            "id": "SSRF003",
            "type": "ssrf",
            "severity": "medium",
            "pattern": r"\.get\s*\(\s*[\"'][a-z]+\s*\+|\.post\s*\(\s*[\"'][a-z]+\s*\+",
            "description": "HTTP method called with concatenated URL — user-controlled host may enable SSRF",
            "recommendation": "Use an allowlist of permitted base URLs. Never concatenate user input directly into the URL hostname.",
            "category": "SSRF",
        },
        # ── Code injection ─────────────────────────────────────────── #
        {
            "id": "CEI001",
            "type": "code_injection",
            "severity": "critical",
            "pattern": r"(?<!ast\.)literal_eval|eval\s*\(\s*[^)]*(?:input|request|arg|param|data|body|text)",
            "description": "eval() called with potentially user-controlled data — arbitrary code execution",
            "recommendation": "Replace eval() with ast.literal_eval() for safe evaluation of literal expressions, or use a proper parser.",
            "category": "CODE_INJECTION",
        },
        {
            "id": "CEI002",
            "type": "code_injection",
            "severity": "critical",
            "pattern": r"exec\s*\(\s*[^)]*(?:input|request|arg|param|data|body|text)",
            "description": "exec() called with user-controlled data — arbitrary code execution",
            "recommendation": "Avoid exec() entirely. Use a restricted sandbox or predefined operations.",
            "category": "CODE_INJECTION",
        },
        {
            "id": "CEI003",
            "type": "code_injection",
            "severity": "high",
            "pattern": r"__import__\s*\(\s*[^)]*(?:input|request|arg|param|data)",
            "description": "Dynamic import with user-controlled module name — arbitrary code execution risk",
            "recommendation": "Use a predefined mapping of allowed module names instead of passing user input to __import__()",
            "category": "CODE_INJECTION",
        },
        # ── Missing auth ───────────────────────────────────────────── #
        {
            "id": "AUT001",
            "type": "missing_authentication",
            "severity": "high",
            "pattern": r"@(?:server|app)\.(?:tool|call_tool)\s*\(\s*\)",
            "description": "MCP tool handler registered without visible authentication — verify that auth is applied",
            "recommendation": "Add authentication checks to all tool handlers that perform destructive or data-exposing operations. Use Depends() or middleware for consistent enforcement.",
            "category": "MISSING_AUTH",
        },
        # ── SQL injection ──────────────────────────────────────────── #
        {
            "id": "SQL001",
            "type": "sql_injection",
            "severity": "critical",
            "pattern": r"(?:execute|executemany)\s*\(\s*[f\"']",
            "description": "SQL query built with f-string or format() — SQL injection risk",
            "recommendation": "Use parameterized queries with placeholders (? or %s). Never interpolate user input directly into SQL strings.",
            "category": "SQL_INJECTION",
        },
        {
            "id": "SQL002",
            "type": "sql_injection",
            "severity": "high",
            "pattern": r"(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?\+|SELECT\s+.*?format\(|SELECT\s+.*?%\(|SELECT\s+.*?f[\"']",
            "description": "SQL query string with concatenation or formatting — SQL injection risk",
            "recommendation": "Use an ORM or parameterized queries. Never concatenate user input into SQL statements.",
            "category": "SQL_INJECTION",
        },
        # ── Unsafe deserialization ─────────────────────────────────── #
        {
            "id": "DES001",
            "type": "insecure_deserialization",
            "severity": "critical",
            "pattern": r"(?:yaml\.load|pickle\.loads|pickle\.load|cPickle\.loads)\s*\(",
            "description": "Unsafe deserialization — yaml.load() and pickle.loads() can execute arbitrary code",
            "recommendation": "Use yaml.safe_load() instead of yaml.load(). Avoid pickle for untrusted data; use JSON instead.",
            "category": "INSECURE_DESERIALIZE",
        },
        # ── Hardcoded secrets (basic) ──────────────────────────────── #
        {
            "id": "SEC001",
            "type": "hardcoded_secret",
            "severity": "high",
            "pattern": r"(?:password|passwd|pwd|secret|api_key|api[_-]?key)\s*[=:]\s*[\"'][^\"']{8,}[\"']",
            "description": "Possible hardcoded credential detected in source code",
            "recommendation": "Move secrets to environment variables or a secrets manager. Never hardcode credentials.",
            "category": "HARDCODED_SECRET",
        },
        {
            "id": "SEC002",
            "type": "hardcoded_secret",
            "severity": "high",
            "pattern": r"(?:-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PRIVATE)\s+KEY-----)",
            "description": "Private key detected in source code — full cryptographic key exposure",
            "recommendation": "Remove the private key from source code. Use a secrets manager or SSH agent. Rotate the compromised key immediately.",
            "category": "HARDCODED_SECRET",
        },
    ]

    @property
    def name(self) -> str:
        return "mcp_implementation_scanner"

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
                if fname.endswith((".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs")):
                    fpath = os.path.join(root, fname)
                    try:
                        with open(fpath, errors="ignore") as f:
                            content = f.read()
                        vulns = self._analyze(content, fpath)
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
        vulns = self._analyze(content, path)
        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=vulns,
            summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
        )

    def _scan_text(self, code: str) -> ScanResult:
        vulns = self._analyze(code, "<inline>")
        return ScanResult(
            tool=self.name,
            target="inline_code",
            vulnerabilities=vulns,
            summary={"files_scanned": 1, "vulnerabilities_found": len(vulns)},
        )

    def _analyze(self, content: str, source: str) -> list[Vulnerability]:
        vulns = []
        seen = set()

        for pattern_def in self.VULN_PATTERNS:
            for match in re.finditer(pattern_def["pattern"], content, re.IGNORECASE):
                lineno = content[: match.start()].count("\n") + 1
                # Get surrounding context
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
                        description=f"[{pattern_def['category']}] {pattern_def['description']}",
                        code=context[:200],
                        recommendation=pattern_def["recommendation"],
                    ))

        return vulns
