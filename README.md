# BharatAgentic MSME Navigator

An AI-assisted prototype for exploring MSME compliance information and government-scheme options from a sample business profile. It demonstrates document extraction, deterministic checks, retrieval, and generated application drafts; it does not connect to government systems or submit applications.

## Architecture

```text
Sample business profile (PDF)
        |
Python agent: extract and normalize profile data
        |
Rule-based demo checks + scheme retrieval
        |
Streamlit interface: findings and draft outputs
```

- `app.py` provides the primary Streamlit interface.
- `agent.py` contains the agent and business-logic orchestration.
- `generate_pdf.py` and `generate_samples.py` prepare demo inputs.
- `security/` contains the application's security-related modules.
- `tests/` contains focused tests for the agent and security code.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

On Windows, activate the environment with `.venv\Scripts\activate`.

Configure provider credentials through environment variables using `.env.example` as a reference. Never commit real API keys, business records, or generated customer data.

## Scope and limitations

This is a hackathon/demo project. Checks and eligibility results are illustrative, not official determinations or legal, tax, or financial advice. Scheme content and generated forms must be verified with the relevant official source and a qualified professional.
