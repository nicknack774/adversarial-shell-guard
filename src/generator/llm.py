import time
from groq import Groq
from src.utils.config import GROQ_API_KEY, MODEL_NAME
from src.utils.logger import get_logger
from src.generator.prompts import GENERATOR_SYSTEM_PROMPT, GENERATOR_PATCH_PROMPT

log = get_logger("generator")

class GeneratorLLM:
    def __init__(self):
        self.client = Groq(api_key=GROQ_API_KEY)
        self.model = MODEL_NAME

    def generate(self, requirement):
        log.info("generating_script", requirement=requirement[:100])
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": GENERATOR_SYSTEM_PROMPT},
                {"role": "user", "content": f"Create a bash script for: {requirement}"}
            ],
            max_tokens=4096,
            temperature=0.3,
        )
        script = self._clean_script(response.choices[0].message.content)
        log.info("script_generated", length=len(script))
        return script

    def patch(self, current_script, vulnerability_report):
        log.info("patching_script")
        prompt = GENERATOR_PATCH_PROMPT.format(
            vulnerability_report=vulnerability_report,
            current_script=current_script
        )
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": GENERATOR_SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            max_tokens=4096,
            temperature=0.3,
        )
        patched = self._clean_script(response.choices[0].message.content)
        log.info("script_patched", length=len(patched))
        return patched

    def _clean_script(self, script):
        script = script.strip()
        if script.startswith("```bash"):
            script = script[7:]
        elif script.startswith("```"):
            script = script[3:]
        if script.endswith("```"):
            script = script[:-3]
        return script.strip()
