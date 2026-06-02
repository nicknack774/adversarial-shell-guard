import tempfile, os
from dataclasses import dataclass
from typing import Optional
from src.utils.config import DOCKER_IMAGE, SANDBOX_TIMEOUT, SANDBOX_MEMORY_LIMIT, SANDBOX_CPU_LIMIT
from src.utils.logger import get_logger

log = get_logger("sandbox")

@dataclass
class SandboxResult:
    exploit_succeeded: bool; stdout: str; stderr: str; exit_code: int
    timed_out: bool = False; error: Optional[str] = None

class SandboxManager:
    def __init__(self):
        try:
            import docker
            self.client = docker.from_env()
            try: self.client.images.get(DOCKER_IMAGE); self.image_ready = True
            except: self.image_ready = self._build_image()
        except Exception as e:
            log.warning("docker_not_available", error=str(e))
            self.client = None; self.image_ready = False

    def _build_image(self):
        try:
            self.client.images.build(path=os.path.dirname(__file__), tag=DOCKER_IMAGE, rm=True)
            return True
        except: return False

    def execute(self, script, exploit):
        if not self.client or not self.image_ready:
            return self._fallback(script, exploit)
        try:
            with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False) as sf:
                sf.write(script); sp = sf.name
            with tempfile.NamedTemporaryFile(mode='w', suffix='.sh', delete=False) as ef:
                ef.write(exploit); ep = ef.name
            container = self.client.containers.run(DOCKER_IMAGE,
                command=f"-c 'chmod +x /sandbox/target.sh /sandbox/exploit.sh && /sandbox/target.sh & sleep 1 && /sandbox/exploit.sh'",
                volumes={sp: {'bind': '/sandbox/target.sh', 'mode': 'ro'}, ep: {'bind': '/sandbox/exploit.sh', 'mode': 'ro'}},
                detach=True, mem_limit=SANDBOX_MEMORY_LIMIT,
                cpu_period=100000, cpu_quota=int(SANDBOX_CPU_LIMIT * 100000),
                network_disabled=True, user="testuser")
            result = container.wait(timeout=SANDBOX_TIMEOUT)
            stdout = container.logs(stdout=True, stderr=False).decode('utf-8', errors='replace')
            stderr = container.logs(stdout=False, stderr=True).decode('utf-8', errors='replace')
            container.remove(force=True); os.unlink(sp); os.unlink(ep)
            success = any(x in stdout for x in ["root:", "EXPLOIT_SUCCESS", "injection successful"])
            return SandboxResult(success, stdout[:5000], stderr[:5000], result.get('StatusCode', -1))
        except Exception as e:
            return SandboxResult(False, "", str(e), -1, error=str(e))

    def _fallback(self, script, exploit):
        log.warning("using_fallback_sandbox")
        bad = sum(1 for x in ["/etc/passwd", "/etc/shadow", "$(", "eval ", "; rm ", "| bash"] if x in exploit)
        good = sum(1 for x in ["set -euo pipefail", "mktemp", "trap"] if x in script)
        return SandboxResult(bad > 1 and good < 2,
            "[FALLBACK - Docker not available]", "", 0,
            error="Docker not available, using heuristic")
