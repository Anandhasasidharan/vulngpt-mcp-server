from pydantic import BaseModel
from typing import Optional


class Vulnerability(BaseModel):
    type: str
    severity: str
    file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    description: str
    code: Optional[str] = None
    recommendation: Optional[str] = None
    cve: Optional[str] = None


class ScanResult(BaseModel):
    tool: str
    target: str
    vulnerabilities: list[Vulnerability]
    summary: dict


class ScanRequest(BaseModel):
    target: str
    scan_type: str = "quick"
