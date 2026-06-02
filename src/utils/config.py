import os
from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

PROJECT_ROOT = Path(__file__).parent.parent.parent
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
MODEL_NAME = os.getenv("MODEL_NAME", "llama-3.3-70b-versatile")
MAX_ITERATIONS = int(os.getenv("MAX_ITERATIONS", "10"))
SECURITY_THRESHOLD = int(os.getenv("SECURITY_THRESHOLD", "90"))
SANDBOX_TIMEOUT = int(os.getenv("SANDBOX_TIMEOUT", "30"))
SANDBOX_MEMORY_LIMIT = os.getenv("SANDBOX_MEMORY_LIMIT", "512m")
SANDBOX_CPU_LIMIT = float(os.getenv("SANDBOX_CPU_LIMIT", "0.5"))
DOCKER_IMAGE = "adversarial-shell-guard-sandbox:latest"
DB_PATH = os.getenv("DB_PATH", str(PROJECT_ROOT / "results.db"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
