# soc-analyst-portfolio

Hi there! I'm Liza Elaine U. Cawas 👋

**Target role:** Remote Tier 1 SOC Analyst

Welcome to my security operations portfolio! I'm making the leap into cybersecurity after 8+ years in healthcare data systems, public health surveillance reporting, and compliance operations. Along the way I developed a deep appreciation for clean documentation, careful verification, and knowing when to escalate an issue, habits that carry straight into defensive security.

I hold CompTIA Security+ and have completed the Google Cybersecurity and Cisco Cyber Defense Analyst programs. Right now I'm focused on sharpening my hands-on alert triage, log analysis, and incident response skills.

---

## Featured: Detection Engineering Lab

Six recorded Windows attack logs analyzed with Hayabusa and Splunk: an ATT&CK coverage matrix, five ticket-style investigation write-ups, two original detections (a Sigma/SPL rule and a Splunk correlation search), and a lessons-learned document, with every limitation documented.

[View the repository](https://github.com/LElaineUC/detection-engineering-lab)


## Certifications

* CompTIA Security+ (SY0-701), Nov 2026
* Certified SOC Analyst Examination Certificate, TCL Cyber Ledger (Score: 960/1000)
* Certified Network Security Practitioner Examination Certificate, TCL Cyber Ledger (950/1000)
* Level 1 Cybersecurity Professional, Department of Information and Communications Technology Cybersecurity Professionals Portal (PCPR) 
* SkillFront ISO/IEC 27001 Information Security Associate™
* Securiti PrivacyOps
* Securiti Data Security Posture Management (DSPM)
* Cisco Networking Academy: Endpoint Security
* Cisco Networking Academy: Cyber Defense Analyst Career Path
* Cisco Networking Academy: Computer Hardware Basics; Hardware & Upgrade Support
* Google Cybersecurity Professional Certificate ([course verification links](./credentials.md))
* Google IT Support Professional Certificate ([course verification links](./credentials.md))

---

## Projects

> **About these projects:** Each one is a lab exercise done on my own machine or with synthetic data. None come from real incidents or employer systems. Where AI tools helped, the project says so.

1. **[01 - Windows Failed Logon Analysis (Event ID 4625)](./01-failed-logon-analysis/README.md)**
   Generated failed network logons with non-existent accounts on my Windows 11 machine, investigated Event ID 4625 in Event Viewer and PowerShell (`Get-WinEvent`), and documented brute-force and password-spraying indicators and escalation criteria.

2. **[02 - Phishing Email Triage & IOC Investigation](./02-phishing-email-triage/README.md)**
   Triaged a simulated phishing email: checked headers and SPF/DKIM/DMARC in MXToolbox, decoded and defanged a Base64 URL in CyberChef, checked the sending IP in VirusTotal (15/92 vendors), and mapped it to MITRE ATT&CK T1566.002.

3. **[03 - Network Traffic Baseline: DNS, TCP Handshake & HTTP (Wireshark)](./03-wireshark-traffic-analysis/README.md)**
   Captured baseline DNS, TCP connection setup, and plaintext HTTP traffic on my own machine, and documented common indicators of C2 beaconing for comparison.

4. **[04 - SIEM Log Analysis, False-Positive Tuning & Event Correlation (Splunk)](./04-siem-log-correlation/README.md)**
   Used a synthetic 11-event Windows dataset in Splunk to tune an SPL search from 4 PowerShell results to 1, decoded a Base64 payload in CyberChef, and built an ATT&CK-mapped timeline (T1059.001, T1021.002 attempted) from Office-spawned PowerShell to attempted SMB lateral movement.

5. **[05 - Incident Response Triage, Escalation & Compliance (Simulated)](./05-incident-response-escalations/README.md)**
   Wrote a Tier 1 account-takeover playbook and a simulated incident ticket (`INC-2026-0842`): enriched a Tor exit IP in AbuseIPDB and VirusTotal, documented containment and a Tier 2 handoff, and summarized RA 10173, HIPAA, and NIST SP 800-61 Rev. 3 breach-assessment considerations.

6. **[06 - Failed-Logon Log Parsing & IOC Enrichment (Python)](./06-log-parsing-ioc-enrichment/README.md)**
   Automated failed-logon triage with a Python script (AI-assisted development, tested and documented by me): regex log parsing, 60-second sliding-window detection of brute-force and password-spraying sources, IP enrichment via a geolocation API and the Tor exit list, and auto-generated Markdown tickets.
---

## Tools Used in These Projects
Event Viewer, PowerShell, Wireshark, Splunk Enterprise (SPL), CyberChef, MXToolbox, VirusTotal, AbuseIPDB, Python, MITRE ATT&CK.

---

## Contact

I'm looking for a remote Tier 1 SOC role and happy to talk shop about defensive security.

* LinkedIn: [linkedin.com/in/le-ucawas-1576b0413](https://www.linkedin.com/in/le-ucawas-1576b0413)
* Email: lizacawas@gmail.com
* Resume: available on request
