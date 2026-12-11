# 05 - Incident Response Triage, Escalation Workflow & Compliance Documentation

## 📌 Objective & Scenario
Simulated an end-to-end Tier 1 SOC investigation and escalation workflow for a suspected **Business Email Compromise (BEC) / Account Takeover** targeting a healthcare operations coordinator (`r.delacruz@medcorp-health.org`). Drawing on my background in healthcare data systems and compliance operations, this project demonstrates structured alert triage, clean ticket documentation, clear Tier 1-to-Tier 2 handoff notes, and regulatory breach-assessment awareness.

---

## 🎫 SOC Incident Ticket Summary

| Field | Details |
| :--- | :--- |
| **Ticket ID** | `INC-2026-0842` |
| **Alert Source** | Microsoft Sentinel / Entra ID Identity Protection |
| **Trigger Rule** | Impossible Travel Activity + Suspicious Mailbox Forwarding Rule |
| **Affected User** | `r.delacruz@medcorp-health.org` (Department: Patient Records & Compliance) |
| **Source IP / Port** | `185.220.101.45` (TCP/443) |
| **Initial Severity** | High -> Escalated to **Critical (P1)** due to PHI/PII data exposure risk |
| **Status** | Contained (Tier 1) & Escalated to Tier 2 Incident Response |

---

## 🔍 Investigation & IOC Enrichment

### 1. Timeline of Events (UTC)
* **`01:12:04Z` — Baseline Activity:** User `r.delacruz` authenticated normally from corporate office IP `112.198.74.12` (Manila, PH) with valid MFA.
* **`01:29:47Z` — Anomalous Sign-In:** Successful single-factor session token replay / login observed for `r.delacruz` from `185.220.101.45` (Frankfurt, Germany)—representing an impossible travel velocity of >10,000 km in 17 minutes.
* **`01:31:15Z` — Persistence & Defense Evasion:** Exchange audit logs recorded `New-InboxRule` named `"..."` configured to automatically forward incoming emails containing keywords `"Invoice"`, `"Patient"`, or `"Billing"` to external address `billing-audit-ext@proton.me` and move originals to `Deleted Items`.

### 2. Threat Intelligence Verification
Queried the external login IP (`185.220.101.45`) across open-source threat intelligence platforms, confirming it is a known **Tor Exit Node** repeatedly reported for credential stuffing and unauthorized access:

![AbuseIPDB Reputation Check](screenshots/01-abuseipdb-reputation.png)

![VirusTotal IP Analysis](screenshots/02-virustotal-ip-check.png)

---

## 🔄 Escalation Decision & Workflow
Following our internal [Tier 1 Triage Playbook](SOC-TRIAGE-PLAYBOOK.md), the alert was classified as a **True Positive Account Takeover** and escalated to Tier 2 IR because:
1. Post-compromise mailbox manipulation (`New-InboxRule`) confirmed active attacker persistence.
2. The targeted user holds access privileges to sensitive patient billing and medical records.

![SOC Escalation Workflow](05-incident-response-escalation/screenshots/03-escalation-workflow-diagram.png.png)

---

## 📝 Tier 1 Escalation Handoff Note (Ticket Documentation)

```text
[TIER 1 ESCALATION HANDOFF - INC-2026-0842]
SUMMARY: Confirmed True Positive account takeover of r.delacruz@medcorp-health.org via Tor exit node 185.220.101.45, followed by creation of a stealth external email forwarding rule.

EVIDENCE COLLECTED:
- Normal login at 01:12:04Z from Manila, PH (112.198.74.12).
- Anomalous login at 01:29:47Z from Tor exit node 185.220.101.45 (flagged malicious in VirusTotal and AbuseIPDB).
- Malicious inbox rule ("...") created at 01:31:15Z forwarding "Patient/Billing/Invoice" emails to external address billing-audit-ext@proton.me.

TIER 1 CONTAINMENT COMPLETED:
1. Revoked all active Entra ID / Microsoft 365 refresh tokens for r.delacruz.
2. Temporarily disabled account sign-in and notified IT Helpdesk to initiate verified out-of-band password & MFA reset.
3. Removed malicious inbox forwarding rule via Exchange Admin Center.

RECOMMENDED TIER 2 & COMPLIANCE NEXT STEPS:
1. Perform full message trace from 01:29Z to containment time to quantify any exfiltrated emails containing PII/PHI.
2. Block external forwarding domain (proton.me) at the mail transport layer if unauthorized.
3. Notify the Data Privacy Officer (DPO) immediately to initiate the 72-hour regulatory breach assessment window.
```

---

## ⚖️ Regulatory & Compliance Impact Assessment
Because the compromised mailbox processes healthcare billing and patient records, immediate coordination between Security Operations and Compliance is mandatory:
* **Philippine Data Privacy Act of 2012 (RA 10173 / NPC Circular 16-03):** Requires mandatory notification to the **National Privacy Commission (NPC)** and affected data subjects within **72 hours** upon knowledge of a personal data breach involving sensitive personal information (such as health and billing records).
* **HIPAA Breach Notification Rule (45 CFR §§ 164.400-414):** Requires documented risk assessment of unauthorized PHI disclosure, preservation of audit logs for 6 years, and timely notification to affected individuals and regulators.
* **NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide):** Followed structured phases across *Detection & Analysis*, *Containment, Eradication & Recovery*, and *Post-Incident Activity* to preserve chain-of-custody logs for compliance auditing.
