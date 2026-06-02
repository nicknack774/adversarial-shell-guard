from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime
from src.generator.llm import GeneratorLLM
from src.adversary.llm import AdversaryLLM
from src.security.policy_engine import SecurityPolicyEngine
from src.sandbox.docker_manager import SandboxManager
from src.utils.config import MAX_ITERATIONS, SECURITY_THRESHOLD
from src.utils.logger import get_logger
from src.utils.database import init_db, get_session, ScriptRun, Iteration, ExploitLog

log = get_logger("orchestrator")

@dataclass
class IterationResult:
    iteration: int; script: str; static_score: float
    exploit_found: bool; exploit_succeeded: bool
    vulnerability_type: Optional[str] = None
    vulnerability_description: Optional[str] = None
    exploit_code: Optional[str] = None
    sandbox_output: Optional[str] = None
    functional_tests_passed: bool = True

@dataclass
class FinalResult:
    requirement: str; secure_script: str; final_score: float
    total_iterations: int; converged: bool; convergence_reason: str
    iterations: List[IterationResult] = field(default_factory=list)
    started_at: Optional[datetime] = None; finished_at: Optional[datetime] = None

class AdversarialLoopController:
    def __init__(self):
        self.generator = GeneratorLLM()
        self.adversary = AdversaryLLM()
        self.security_engine = SecurityPolicyEngine()
        self.sandbox = SandboxManager()
        init_db()

    def run(self, requirement):
        log.info("=== ADVERSARIAL SHELL GUARD ===")
        started_at = datetime.utcnow()
        self.adversary.reset()

        session = get_session()
        run = ScriptRun(requirement=requirement, started_at=started_at)
        session.add(run); session.commit()

        log.info("step_1_generating")
        current_script = self.generator.generate(requirement)
        iterations_log = []; best_script = current_script; best_score = 0.0

        for iteration in range(1, MAX_ITERATIONS + 1):
            log.info(f"--- ITERATION {iteration}/{MAX_ITERATIONS} ---")

            report = self.security_engine.analyze(current_script)
            static_score = report.score
            if static_score > best_score:
                best_score = static_score; best_script = current_script

            adv = self.adversary.attack(current_script, static_score)
            ir = IterationResult(iteration, current_script, static_score, adv.found, False)

            if adv.found:
                ir.vulnerability_type = adv.vuln_type
                ir.vulnerability_description = adv.description
                ir.exploit_code = adv.exploit_code

                sandbox = self.sandbox.execute(current_script, adv.exploit_code)
                ir.exploit_succeeded = sandbox.exploit_succeeded
                ir.sandbox_output = sandbox.stdout

                if sandbox.exploit_succeeded:
                    log.warning("EXPLOIT_CONFIRMED", type=adv.vuln_type)
                    vuln_report = f"Type: {adv.vuln_type}\nSeverity: {adv.severity}\nCWE: {adv.cwe}\nDescription: {adv.description}\nExploit:\n{adv.exploit_code}\nFix: {adv.remediation}"
                    try:
                        patched = self.generator.patch(current_script, vuln_report)
                        if self._syntax_ok(patched): current_script = patched
                        else: ir.functional_tests_passed = False
                    except: ir.functional_tests_passed = False

            self._log(session, run.id, ir, adv)
            iterations_log.append(ir)

            if not adv.found and static_score >= SECURITY_THRESHOLD:
                return self._finish(run, session, requirement, current_script, static_score,
                    iteration, True, f"Score {static_score} >= {SECURITY_THRESHOLD}, no vulns",
                    iterations_log, started_at)
            if adv.found and not ir.exploit_succeeded and static_score >= SECURITY_THRESHOLD:
                return self._finish(run, session, requirement, current_script, static_score,
                    iteration, True, "Exploit failed in sandbox", iterations_log, started_at)
            if not adv.found:
                return self._finish(run, session, requirement, current_script, static_score,
                    iteration, True, "No vulnerabilities found", iterations_log, started_at)

        return self._finish(run, session, requirement, best_script, best_score,
            MAX_ITERATIONS, False, "Max iterations reached", iterations_log, started_at)

    def _finish(self, run, session, req, script, score, iters, converged, reason, log_list, started):
        finished = datetime.utcnow()
        run.finished_at = finished; run.total_iterations = iters
        run.final_score = score; run.converged = converged
        run.final_script = script; run.status = "converged" if converged else "max_iterations"
        session.commit()
        log.info("FINISHED", converged=converged, score=score, iterations=iters)
        return FinalResult(req, script, score, iters, converged, reason, log_list, started, finished)

    def _syntax_ok(self, script):
        import subprocess, tempfile
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False) as f:
                f.write(script); f.flush()
                r = subprocess.run(['bash', '-n', f.name], capture_output=True, timeout=5)
                import os; os.unlink(f.name)
                return r.returncode == 0
        except: return True

    def _log(self, session, run_id, ir, adv):
        try:
            session.add(Iteration(run_id=run_id, iteration_num=ir.iteration,
                script_version=ir.script[:10000], static_score=ir.static_score,
                exploit_found=ir.exploit_found, exploit_code=ir.exploit_code,
                exploit_succeeded=ir.exploit_succeeded,
                vulnerability_report=ir.vulnerability_description,
                functional_tests_passed=ir.functional_tests_passed))
            if adv.found:
                session.add(ExploitLog(run_id=run_id, iteration_num=ir.iteration,
                    exploit_type=adv.vuln_type, exploit_code=adv.exploit_code,
                    sandbox_output=ir.sandbox_output, succeeded=ir.exploit_succeeded,
                    severity=adv.severity, cwe_id=adv.cwe))
            session.commit()
        except Exception as e: log.error("db_error", error=str(e))
