import urllib.request
import urllib.error
import json
import logging

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)

OSV_API = "https://api.osv.dev/v1/query"


class OsvDependencyScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "osv_dependency_scanner"

    def scan(self, target: str) -> ScanResult:
        """target can be a requirements.txt path or a pip package string like 'flask==2.0.1'"""
        if target.endswith(".txt") or target.endswith(".in"):
            return self._scan_file(target)
        return self._scan_package(target)

    def _query_osv(self, package_name: str, version: str | None = None) -> list[dict]:
        body = {"package": {"name": package_name, "ecosystem": "PyPI"}}
        if version:
            body["version"] = version

        req = urllib.request.Request(
            OSV_API,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read())
                return data.get("vulns", [])
        except (urllib.error.URLError, urllib.error.HTTPError) as e:
            logger.error(f"OSV API error: {e}")
            return []

    def _scan_file(self, path: str) -> ScanResult:
        vulns = []
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("#", "-i", "--index")):
                    continue
                if "==" in line and "#" not in line.split("#")[0]:
                    parts = line.split("==")
                    name = parts[0].strip()
                    version = parts[1].strip()
                    results = self._query_osv(name, version)
                    for vuln in results:
                        vulns.append(self._osv_to_vuln(vuln, name))
                elif ">" not in line and "<" not in line and ";" not in line:
                    name = line.split()[0].strip()
                    results = self._query_osv(name)
                    for vuln in results:
                        vulns.append(self._osv_to_vuln(vuln, name))

        return ScanResult(
            tool=self.name,
            target=path,
            vulnerabilities=vulns,
            summary={"packages_checked": 1, "vulnerabilities_found": len(vulns)},
        )

    def _scan_package(self, package_string: str) -> ScanResult:
        vulns = []
        if "==" in package_string:
            name, version = package_string.split("==", 1)
            results = self._query_osv(name.strip(), version.strip())
        else:
            name = package_string.strip()
            results = self._query_osv(name)

        for vuln in results:
            vulns.append(self._osv_to_vuln(vuln, name))

        return ScanResult(
            tool=self.name,
            target=package_string,
            vulnerabilities=vulns,
            summary={"packages_checked": 1, "vulnerabilities_found": len(vulns)},
        )

    def _osv_to_vuln(self, vuln: dict, package: str) -> Vulnerability:
        aliases = vuln.get("aliases", [])
        cve = next((a for a in aliases if a.startswith("CVE-")), None)
        severity = "High"
        if vuln.get("database_specific"):
            severity = vuln["database_specific"].get("severity", "High")
        summary = vuln.get("summary", vuln.get("details", "No details available"))
        return Vulnerability(
            type="dependency_vulnerability",
            severity=severity,
            file=package,
            description=summary[:500],
            cve=cve,
            recommendation=f"Upgrade {package} to a patched version. See: {vuln.get('reference', '')}",
        )
