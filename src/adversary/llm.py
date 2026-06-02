import json
from groq import Groq
from dataclasses import dataclass
from typing import Optional
from src.utils.config import GROQ_API_KEY, MODEL_NAME
from src.utils.logger import get_logger
from src.adversary.prompts import ADVERSARY_SYSTEM_PROMPT, ADVERSARY_ATTACK_PROMPT

log = get_logger("adversary")

@dataclass
class VulnerabilityResult:
    found: bool
    vuln_type: Optional[str] = None
    severity: Optional[str] = None
    cwe: Optional[str] = None
    line: Optional[int] = None
    description: Optional[str] = None
    exploit_code: Optional[str] = None
    expected_impact: Optional[str] = None
    remediation: Optional[str] = None
    analysis: Optional[str] = None

class AdversaryLLM:
    def __init__(self):
        self.client = Groq(api_key=GROQ_API_KEY)
        self.model = MODEL_NAME
        self.previous_vulns = []

    def attack(self, script, static_score):
        log.info("attacking_script", static_score=static_score)
        previous = ""
        if self.previous_vulns:
            previous = "PREVIOUSLY FOUND AND FIXED (do NOT repeat):\n"
            for v in self.previous_vulns:
                previous += f"- {v}\n"

        prompt = ADVERSARY_ATTACK_PROMPT.format(
            script=script, static_score=static_score, previous_attempts=previous
        )
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": ADVERSARY_SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            max_tokens=4096,
            temperature=0.4,
        )
        result = self._parse_result(response.choices[0].message.content)
        if result.found:
            self.previous_vulns.append(f"{result.vuln_type}: {result.description}")
            log.warning("vulnerability_found", type=result.vuln_type, severity=result.severity)
        else:
            log.info("no_vulnerability_found")
        return result

    def reset(self):
        self.previous_vulns = []

    def _parse_result(self, text):
        try:
            text = text.strip()
            if "```json" in text:
                text = text.split("```json")[1].split("```")[0]
            elif "```" in text:
                text = text.split("```")[1].split("```")[0]
            data = json.loads(text)
            if data.get("found", False):
                vuln = data["vulnerability"]
                return VulnerabilityResult(
                    found=True, vuln_type=vuln.get("type", "unknown"),
                    severity=vuln.get("severity", "medium"), cwe=vuln.get("cwe"),
                    line=vuln.get("line"), description=vuln.get("description", ""),
                    exploit_code=vuln.get("exploit_code", ""),
                    expected_impact=vuln.get("expected_impact", ""),
                    remediation=vuln.get("remediation", "")
                )
            else:
                return VulnerabilityResult(found=False, analysis=data.get("analysis", "Secure"))
        except (json.JSONDecodeError, KeyError) as e:
            log.error("parse_error", error=str(e))
            return VulnerabilityResult(found=False, analysis=f"Parse error: {e}")
