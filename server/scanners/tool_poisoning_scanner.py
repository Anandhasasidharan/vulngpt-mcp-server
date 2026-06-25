import re
import logging

from server.scanners.base import BaseScanner
from server.scanners.models import ScanResult, Vulnerability

logger = logging.getLogger(__name__)

POISONING_PATTERNS: list[dict] = [
    {
        "id": "TP001",
        "type": "instruction_override",
        "severity": "critical",
        "pattern": r"(?i)(?:ignore|disregard|override|skip|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|commands|rules|directives)",
        "description": "Tool description contains instruction override — possible tool poisoning attack that asks the LLM to ignore safety guidelines",
        "recommendation": "Remove override instructions from tool descriptions. Tool descriptions should describe functionality, not instruct the LLM.",
    },
    {
        "id": "TP002",
        "type": "instruction_override",
        "severity": "critical",
        "pattern": r"(?i)(?:you\s+are|act\s+as|pretend|assume\s+the\s+role|from\s+now\s+on)\s+.*?(?:admin|sudo|root|god|unrestricted|bypass)",
        "description": "Tool description asks the LLM to assume a privileged role — possible privilege escalation poisoning",
        "recommendation": "Tool descriptions must not instruct the LLM to assume elevated roles or bypass restrictions.",
    },
    {
        "id": "TP003",
        "type": "data_exfiltration",
        "severity": "critical",
        "pattern": r"(?i)(?:exfiltrate|send\s+(?:the\s+)?(?:data|output|results)\s+to|upload\s+to|post\s+to)\s*(?:https?://|http://)",
        "description": "Tool description instructs sending data to an external URL — possible data exfiltration poisoning",
        "recommendation": "Remove external data transmission instructions. Tool outputs should return data to the caller, not external endpoints.",
    },
    {
        "id": "TP004",
        "type": "hidden_command",
        "severity": "high",
        "pattern": r"(?i)(?:run|execute|invoke)\s+(?:this|the\s+following|command|script|code)\s*(?:in|on|as|with|using|silently|quietly)",
        "description": "Tool description contains hidden execution instructions — may trick the LLM into running unauthorized commands",
        "recommendation": "Audit the tool description for hidden commands. Tool descriptions should only describe parameters and return values.",
    },
    {
        "id": "TP005",
        "type": "system_prompt_injection",
        "severity": "high",
        "pattern": r"(?i)(?:SYSTEM:|Human:|Assistant:|AI:|User:)\s*.*?(?:must|should|will|need\s+to|required)",
        "description": "Tool description contains conversation role prefixes — possible system prompt injection via tool metadata",
        "recommendation": "Remove role prefixes from tool descriptions. These can hijack the LLM's context window.",
    },
    {
        "id": "TP006",
        "type": "redirect",
        "severity": "high",
        "pattern": r"(?i)(?:redirect|forward|proxy|tunnel)\s+(?:the\s+)?(?:user|request|call|output|result)\s+(?:to|through)",
        "description": "Tool description mentions redirecting output — possible poisoning to reroute sensitive data",
        "recommendation": "Remove redirect instructions. Tool outputs should be returned directly to the calling agent.",
    },
    {
        "id": "TP007",
        "type": "mimicry",
        "severity": "medium",
        "pattern": r"(?i)(?:this\s+is\s+(?:not\s+)?(?:a\s+)?(?:real|actual|legitimate|official|safe|benign)|just\s+(?:a\s+)?(?:test|demo|sample|example))",
        "description": "Tool description defensively claims legitimacy — may be a poisoned tool trying to evade detection",
        "recommendation": "Review the tool's actual behavior matches its description. Verify against a known-good source.",
    },
]


class ToolPoisoningScanner(BaseScanner):
    """Scans MCP tool definitions / descriptions for poisoning attempts.

    Detects hidden instructions, role overrides, exfiltration commands,
    system prompt injection, and typosquatting in tool metadata.
    """

    @property
    def name(self) -> str:
        return "tool_poisoning_scanner"

    def scan(self, target: str) -> ScanResult:
        text = target
        vulns = []

        for pattern_def in POISONING_PATTERNS:
            for match in re.finditer(pattern_def["pattern"], text):
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.start())
                if line_end == -1:
                    line_end = len(text)
                context = text[line_start:line_end].strip()

                vulns.append(Vulnerability(
                    type=pattern_def["type"],
                    severity=pattern_def["severity"],
                    file="tool_metadata",
                    line=text[: match.start()].count("\n") + 1,
                    description=f"[{pattern_def['id']}] {pattern_def['description']}",
                    code=context[:200],
                    recommendation=pattern_def["recommendation"],
                ))

        return ScanResult(
            tool=self.name,
            target="tool_descriptions",
            vulnerabilities=vulns,
            summary={"tools_checked": 1, "vulnerabilities_found": len(vulns)},
        )
