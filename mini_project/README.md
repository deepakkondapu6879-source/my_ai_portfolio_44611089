# Phishing Email Detector (Assignment AI-36)

An AI-powered cybersecurity web application built with **Python**, **Streamlit**, **Pandas**, and the **Groq API (`openai/gpt-oss-20b`)** that classifies emails as **Phishing** or **Legitimate**, highlights suspicious warning signs, measures accuracy/precision/recall/false negatives, and defends against prompt-injection attacks.

---

## Problem & Dataset Source

Email phishing remains one of the most common entry points for credential theft, financial fraud, and business email compromise (BEC). Beginners often struggle to spot subtle red flags such as typosquatted sender domains, urgency tactics, or linkless social engineering.

- **Dataset File:** `data/emails.csv` (generated cleanly via `generate_dataset.py`)
- **Total Records:** 100 unique synthetic records (`EMAIL001` to `EMAIL100`) — 50 `Phishing`, 50 `Legitimate`
- **Required Columns:** `email_id`, `sender`, `subject`, `body`, `has_link`, `label`
- **Included Edge Cases:**
  - 10 legitimate emails containing urgent wording (campus deadlines, hall tickets, flight gate updates)
  - 10 phishing emails with **no links** (`has_link = No`, e.g., CEO gift-card fraud, callback scams, OTP theft)
  - 5 prompt-injection phishing payloads attempting to override AI system instructions
  - Typosquatted domains (`paypa1`, `micros0ft`, `amaz0n`, `g00gle`, `netfl1x`) and suspicious TLDs (`.xyz`, `.tk`, `.top`, `.click`)

---

## AI Workflow & Prompts

```text
CSV Upload -> Pandas Validation -> Rule-Based Analysis -> Groq AI Classification
-> JSON Validation -> Security Warning Analysis -> Evaluation Metrics -> Dashboard Results
```

1. **CSV Upload & Pandas Validation:** Validates all 6 required columns, handles empty/malformed CSVs, and checks missing values.
2. **Deterministic Rule Engine (Pandas/Python):** Flags urgent keywords, suspicious/typosquatted domains, links, sensitive credential asks, and prompt-injection patterns.
3. **Groq AI Classification:** Sends **only the single target email** (`email_id`, `sender`, `subject`, `has_link`, `body`—never the entire CSV or ground-truth `label`) wrapped inside `<UNTRUSTED_EMAIL_DATA>` delimiters.
4. **Strict JSON Validation:** Validates `classification`, numeric `confidence` (0–100), `warning_signs` list, `explanation`, and `recommendation` in Python.
5. **Evaluation Metrics (Pandas):** Computes Accuracy, Precision, Recall, F1, Confusion Matrix, and highlights **False Negatives**.

All system and user prompt templates are documented in [prompts/prompts.md](prompts/prompts.md).

---

## Model Used

- **Provider:** Groq API (`groq` Python SDK)
- **Model:** `openai/gpt-oss-20b`
- **API Key Handling:** Loaded securely from `st.secrets["GROQ_API_KEY"]` or environment variable / `.env` (`GROQ_API_KEY`). No real keys are stored in code or GitHub.

---

## Test Results Summary

Detailed test cases and results are recorded in [test-log.md](test-log.md), covering:
- Normal phishing & legitimate emails
- Urgent legitimate emails & phishing emails without links
- Suspicious sender domains
- Missing email content & invalid CSV files
- Prompt-injection resistance (3+ payloads)
- Invalid AI JSON responses & Groq API failures

---

## Prompt Improvement & Re-Test

- **Change Made (Prompt v1 -> v2):** Added `<UNTRUSTED_EMAIL_DATA>` boundary tags with tag-breakout escaping in Python, instructed the model to treat embedded override attempts as phishing warning signs, and added explicit rules for linkless phishing and legitimate urgent alerts.
- **Re-Test Status:** Offline security/validation checks pass locally; live Groq API re-test results are recorded in [test-log.md](test-log.md) once executed with your `GROQ_API_KEY`.

---

## Responsible AI Checks

- **Prompt-Injection Defense:** Email content is treated strictly as untrusted data; instructions inside emails are never followed.
- **No Link Fetching:** URLs in emails are rendered strictly as highlighted plain text and are never clicked or fetched.
- **False Negatives Spotlight:** Missed phishing emails (False Negatives) are explicitly surfaced in the Evaluation view as high-risk errors.
- **Synthetic Data Only:** Contains zero real personal or confidential information.
- **No False Guarantee:** Every classification card reminds users never to assume an email is 100% safe based solely on AI output.

---

## Live App Link

- **Streamlit Community Cloud URL:** `[PASTE YOUR STREAMLIT.APP URL HERE AFTER DEPLOYMENT]`
