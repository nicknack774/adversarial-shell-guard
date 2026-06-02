# Adversarial Shell Guard

LLM-vs-LLM Security Validation for Bash Script Generation

## Quick Start

```bash
pip install -r requirements.txt
cp .env.example .env
# Edit .env → add your GEMINI_API_KEY
python main.py run "Create a script that adds user bob with sudo access"
```

## Usage

```bash
# Generate secure script
python main.py run "backup /data to /backup daily" -o secure.sh -r report.json

# Harden existing script  
python main.py harden my_script.sh -o hardened.sh

# Quick scan (no LLM)
python main.py scan my_script.sh

# Web UI
streamlit run app.py
```

## How It Works

1. User enters requirement
2. Generator (Gemini) creates bash script
3. Adversary (Gemini) tries to break it
4. Sandbox (Docker) runs the exploit
5. If exploit works → Generator patches → loop back
6. If exploit fails → Script is secure

## Author
Nihal Singh 77963
