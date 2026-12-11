# 06 - Automated Python & AI IOC Enrichment Triage Assistant

## 📌 Objective & Scenario
Built a lightweight Python command-line automation tool (`ioc_triage_assistant.py`) designed to eliminate repetitive Tier 1 SOC manual lookup tasks. The script ingests a batch of suspicious IP addresses, queries the **VirusTotal API v3** for threat intelligence reputation scores, leverages the **Google Gemini API** to draft standardized Tier 1 ticket triage notes, and exports a structured Markdown report (`triage_report.md`).

---

## 🛠️ Tools & Technologies
* **Language & Libraries:** Python 3 (`requests`, `os`, `time`)
* **Threat Intelligence API:** VirusTotal REST API v3
* **Generative AI Integration:** Google Gemini API (`gemini-2.5-flash`)
* **Security Best Practices:** Environment variable handling (`os.getenv`) and `.env.example` credential sanitization

---

## ⚙️ How It Works
1. **Batch Ingestion:** Reads raw Indicators of Compromise (IPs) from `suspicious_ips.txt`.
2. **Automated Threat Lookup:** Queries VirusTotal's `/api/v3/ip_addresses/{ip}` endpoint to extract malicious/suspicious vendor detection counts, Autonomous System Owner (ASN), and geolocation.
3. **Rate-Limit Handling:** Implements a `16-second` throttle between API calls to stay cleanly within VirusTotal's free public API tier (4 requests/minute).
4. **AI-Assisted Summarization:** Feeds structured enrichment telemetry into the Gemini API with a constrained Tier 1 SOC prompt to generate a concise, objective 2-sentence ticket note and containment recommendation.
5. **Report Generation:** Outputs a copy-pasteable Markdown summary table to `triage_report.md` ready for incident ticketing systems.

---

## 📸 Execution & Output Proof

### 1. CLI Script Execution
Running `ioc_triage_assistant.py` against a mixed list of known malicious indicators (`185.220.101.45`, `45.33.32.156`) and a benign baseline IP (`8.8.8.8`):

![Terminal Script Execution](screenshots/01-terminal-script-execution.png)

### 2. Generated Markdown Triage Report (`triage_report.md`)
Automated output combining VirusTotal detection ratios with AI-drafted Tier 1 analyst notes:

![Generated Triage Report](screenshots/02-generated-triage-report.png)

---

## 🔒 Security & Operational Caveats
* **Secret Management:** API keys are loaded via environment variables (`VT_API_KEY`, `GEMINI_API_KEY`) rather than hardcoded into source control.
* **Human-in-the-Loop Verification:** AI-generated triage notes are used strictly to accelerate initial documentation and are verified by a Tier 1 analyst before taking containment actions.
