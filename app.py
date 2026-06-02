import streamlit as st
import json

st.set_page_config(page_title="Adversarial Shell Guard", page_icon="🛡️", layout="wide")
st.title("Adversarial Shell Guard")
st.caption("LLM-vs-LLM Security Validation for Bash Scripts")

with st.sidebar:
    max_iter = st.slider("Max Iterations", 1, 10, 10)
    threshold = st.slider("Security Threshold", 50, 100, 90)

tab1, tab2, tab3 = st.tabs(["Generate", "Harden", "Quick Scan"])

with tab1:
    req = st.text_area("Describe the bash script:", placeholder="e.g., Add user bob with sudo access", height=100)
    if st.button("Generate & Secure", type="primary"):
        if req:
            from src.orchestrator.loop_controller import AdversarialLoopController
            from src.utils import config
            config.MAX_ITERATIONS = max_iter; config.SECURITY_THRESHOLD = threshold
            with st.spinner("Running adversarial loop..."):
                result = AdversarialLoopController().run(req)
            if result.converged:
                st.success(f"Converged after {result.total_iterations} iterations | Score: {result.final_score}/100")
            else:
                st.warning(f"Max iterations | Score: {result.final_score}/100")
            col1, col2 = st.columns(2)
            with col1:
                for i in result.iterations:
                    with st.expander(f"Iteration {i.iteration} - Score: {i.static_score:.0f}"):
                        if i.exploit_found: st.error(f"{i.vulnerability_type}: {i.vulnerability_description}")
                        else: st.success("Secure")
            with col2:
                st.code(result.secure_script, language="bash")
                st.download_button("Download", result.secure_script, file_name="secure_script.sh")

with tab2:
    uploaded = st.file_uploader("Upload bash script", type=["sh", "bash"])
    if uploaded and st.button("Harden"):
        from src.orchestrator.loop_controller import AdversarialLoopController
        with st.spinner("Hardening..."):
            result = AdversarialLoopController().run(f"Harden:\n```bash\n{uploaded.read().decode()}\n```")
        st.code(result.secure_script, language="bash")

with tab3:
    scan_file = st.file_uploader("Upload for scan", type=["sh", "bash"], key="scan")
    if scan_file and st.button("Scan"):
        from src.security.policy_engine import SecurityPolicyEngine
        report = SecurityPolicyEngine().analyze(scan_file.read().decode())
        st.metric("Score", f"{report.score}/100")
        for i in report.issues:
            st.write(f"Line {i.line}: **{i.severity}** - {i.description}")
