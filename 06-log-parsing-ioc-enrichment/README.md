# 06 - Failed-Logon Log Parsing & IOC Enrichment (Python)

> **Note:** Small educational project, developed with AI assistance and reviewed and tested by me. The log is **synthetic**. IPs `185.220.101[.]45` (a public Tor exit relay) and `45.33.32[.]156` (Nmap's public scan-test host) are real public addresses used only to practice lookups. No API keys are used.

## Objective
Parse an authentication log, detect brute-force and password-spraying sources, enrich flagged IPs, and generate a Markdown report with draft tickets, followed by a human-reviewed AI-assisted ticket-drafting step.

## How It Works
1. `make_sample_log.py` generates a synthetic log of 64 events (normal noise, a spray from one source, a brute force plus a successful logon from another).
2. `failed_logon_ioc_triage.py`:
   * **Parses** each line with a regex (Event IDs 4625 and 4624), skipping malformed lines.
   * **Detects** sources with 5 or more failures inside any 60-second sliding window, then classifies them: 4 or more distinct accounts means spraying (T1110.003), otherwise heavy failures on one account means brute force (T1110.001).
   * **Correlates** a successful logon (4624) from the same source after the failures.
   * **Enriches** flagged IPs through the free ip-api.com service (geo, ISP, ASN) and the Tor Project's public exit list. Lookups are throttled to stay under the free limit.
   * **Writes** `triage_report.md` with a table and a draft ticket per source.
3. **AI-assisted step (manual):** I gave an AI assistant only the report table and asked for ticket notes using only those facts. I then verified every statement and recorded the corrections in `ai-assisted-ticket.md`.

## How to Run (Windows)
```
pip install requests
python make_sample_log.py
python failed_logon_ioc_triage.py
```

## Results (DEC/12/2026)
* Parsed [38] failed and [26] successful logons, [0] skipped lines
* Flagged: `185.220.101[.]45` (password spraying, [8] accounts, Tor exit: [Yes]); `45.33.32[.]156` (brute force on `admin`, successful logon followed: [YES])

![Sample log](screenshots/01-sample-log.png)
![Script run](screenshots/02-script-run.png)
![Report](screenshots/03-triage-report.png)

## What I Learned
[Two or three honest sentences from notes.txt: errors you hit, what you fixed, and one thing the AI got wrong.]

## Limitations
* Synthetic data, one log format, fixed thresholds
* ip-api's free tier uses HTTP (no TLS), so I send only public IP addresses; the free limit is 45 requests/minute
* Geolocation of Tor and VPN addresses is unreliable
* AI notes can be wrong and must be reviewed before use; only synthetic data was shared with the AI service
