import subprocess, re, json, tempfile, os
from dataclasses import dataclass, field
from typing import List
from src.utils.logger import get_logger

log = get_logger("security")

@dataclass
class SecurityIssue:
    rule: str; severity: str; line: int; description: str; penalty: int

@dataclass
class SecurityReport:
    score: float; issues: List[SecurityIssue] = field(default_factory=list)
    shellcheck_issues: int = 0; custom_rule_issues: int = 0

class SecurityPolicyEngine:
    CUSTOM_RULES = [
        (r'\beval\b', "Use of eval - arbitrary code execution", "critical", 20),
        (r'\bexec\b\s', "Use of exec - dangerous", "critical", 20),
        (r'chmod\s+777', "chmod 777 - world writable", "high", 10),
        (r'chmod\s+666', "chmod 666 - world writable file", "high", 10),
        (r'\bsource\b\s+\$', "Sourcing from variable", "high", 10),
        (r'/tmp/[a-zA-Z]', "Hardcoded /tmp path - use mktemp", "high", 10),
        (r'\brm\b\s+-rf\s+/', "rm -rf on root path", "medium", 5),
        (r'\bcurl\b.*\|\s*\bbash\b', "Piping curl to bash", "medium", 5),
        (r'\bwget\b.*\|\s*\bbash\b', "Piping wget to bash", "medium", 5),
    ]

    def analyze(self, script):
        issues = self._run_shellcheck(script) + self._run_custom_rules(script) + self._check_headers(script)
        score = max(0, 100 - sum(i.penalty for i in issues))
        report = SecurityReport(score=score, issues=issues,
            shellcheck_issues=len([i for i in issues if i.rule.startswith("SC")]),
            custom_rule_issues=len([i for i in issues if not i.rule.startswith("SC")]))
        log.info("security_analysis", score=score, issues=len(issues))
        return report

    def _run_shellcheck(self, script):
        issues = []
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False) as f:
                f.write(script); tmp = f.name
            result = subprocess.run(["shellcheck", "-f", "json", "-s", "bash", tmp],
                capture_output=True, text=True, timeout=10)
            os.unlink(tmp)
            if result.stdout:
                for finding in json.loads(result.stdout):
                    sev = {"error": "high", "warning": "medium", "info": "low", "style": "low"}
                    pen = {"error": 8, "warning": 4, "info": 1, "style": 1}
                    level = finding.get("level", "info")
                    issues.append(SecurityIssue(f"SC{finding.get('code', '0000')}",
                        sev.get(level, "low"), finding.get("line", 0),
                        finding.get("message", ""), pen.get(level, 1)))
        except FileNotFoundError: log.warning("shellcheck_not_installed")
        except Exception as e: log.error("shellcheck_error", error=str(e))
        return issues

    def _run_custom_rules(self, script):
        issues = []
        for num, line in enumerate(script.split('\n'), 1):
            if line.strip().startswith('#'): continue
            for pat, desc, sev, pen in self.CUSTOM_RULES:
                if re.search(pat, line):
                    issues.append(SecurityIssue("CUSTOM", sev, num, desc, pen))
        return issues

    def _check_headers(self, script):
        issues = []
        if not script.strip().startswith("#!/bin/bash"):
            issues.append(SecurityIssue("HEADER", "medium", 1, "Missing shebang", 5))
        if "set -e" not in script and "set -euo" not in script:
            issues.append(SecurityIssue("HEADER", "medium", 1, "Missing set -e", 5))
        if "set -u" not in script and "set -euo" not in script:
            issues.append(SecurityIssue("HEADER", "medium", 1, "Missing set -u", 5))
        return issues
