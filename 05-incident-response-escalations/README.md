# 05 - Incident Response Triage, Escalation Workflow & Compliance Documentation

> **Scenario note:** This is a **fictional exercise**. The organization, user, timeline, and mailbox events are a scenario I wrote; no real logs were used, and I did not use Microsoft Sentinel, Entra ID, or Exchange. Domains use the reserved `.example` TLD and `203.0.113.12` is a documentation IP. The attacker IP `185.220.101[.]45` is a real public Tor exit relay that I used only to practice reputation lookups. The [playbook](SOC-TRIAGE-PLAYBOOK.md) is one I wrote for this exercise.

## Objective
Simulate a Tier 1 SOC investigation and escalation for a suspected account takeover with a mailbox forwarding rule, at a healthcare organization. Drawing on my background in healthcare data and compliance operations, this project shows structured triage, clean ticket documentation, a Tier 1-to-Tier 2 handoff, and awareness of breach-notification obligations.

---

## Incident Ticket Summary

| Field | Details |
| :--- | :--- |
| **Ticket ID** | `INC-2026-0842` (simulated) |
| **Alert Source** | Simulated Entra ID Identity Protection-style alert |
| **Trigger** | Impossible travel + suspicious mailbox forwarding rule |
| **Affected User** | `r.delacruz@medcorp-health.example` (Patient Records & Compliance) |
| **Source IP** | `185.220.101[.]45` (TCP/443) |
| **Severity** | High, raised to **Critical (P1)** because PHI/PII exposure is possible |
| **Status** | Escalated to Tier 2 Incident Response |

---

## Investigation

### 1. Timeline (UTC, scenario)
* **01:12:04Z** - `r.delacruz` signs in from the corporate office IP `203.0.113.12` (Manila) with MFA.
* **01:29:47Z** - Successful sign-in from `185.220.101[.]45` (Germany) with **no MFA challenge observed**, consistent with a stolen password or token replay (cause undetermined). Manila to Germany in 17 minutes is not physically possible, though Tor geolocation is unreliable and VPN users can also trigger impossible-travel alerts.
* **01:31:15Z** - `New-InboxRule` named `"..."` (a name often used to evade review) forwards messages containing "Invoice", "Patient", or "Billing" to `billing-audit-ext@external-mail.example` and moves originals to Deleted Items.

### 2. Threat Intelligence (lookups on [date])
* **AbuseIPDB:** 100% abuse confidence, 7,117 reports from 735 reporters, tagged Tor exit node, AS60729, Germany.
* **VirusTotal:** 14/92 vendors flagged the IP; `tor` tag; AS 60729.
* **Interpretation:** Tor use alone isn't proof of malice, but a Tor sign-in on a healthcare account that normally signs in from the office, followed by a forwarding rule, is high risk.

![AbuseIPDB](01-abuseipdb-reputation.png)
![VirusTotal](02-virustotal-ip-check.png)

---

## Escalation Decision
Following the [playbook](SOC-TRIAGE-PLAYBOOK.md), I classified this as a **suspected account takeover** and escalated to Tier 2 IR because:
1. A forwarding rule created shortly after the anomalous sign-in suggests attacker persistence.
2. The user has access to patient billing and records.

![Escalation workflow](03-escalation-workflow-diagram.png.png)

---

## Tier 1 Handoff Note (simulated)

```text
[TIER 1 ESCALATION HANDOFF - INC-2026-0842 (SIMULATED)]
SUMMARY: Suspected account takeover of r.delacruz@medcorp-health.example from Tor exit IP 185.220.101[.]45, followed by creation of an external forwarding rule.

EVIDENCE:
- Normal sign-in 01:12:04Z from 203.0.113.12 (Manila), MFA satisfied.
- Anomalous sign-in 01:29:47Z from 185.220.101[.]45; no MFA challenge observed.
- Inbox rule "..." created 01:31:15Z forwarding Invoice/Patient/Billing mail to an external address.
- IP reputation: AbuseIPDB 100% confidence; VirusTotal 14/92.

RECOMMENDED CONTAINMENT (in this order, per playbook):
1. Export the rule details, sign-in logs, and a message trace for 01:29Z onward BEFORE making changes.
2. Revoke refresh tokens and sessions for the user.
3. Disable sign-in; ask IT Helpdesk for a verified out-of-band password and MFA reset.
4. Remove the forwarding rule once its details are preserved.

FOR TIER 2 / COMPLIANCE:
1. Review the message trace to estimate which emails with PII/PHI were forwarded.
2. Restrict automatic forwarding to external domains; review other mailboxes for similar rules.
3. Notify the Data Privacy Officer now and record the time of discovery, since breach-notification clocks run from knowledge of a breach.
```

---

## Regulatory Awareness (general summary, not legal advice)
* **RA 10173 / NPC Circular 16-03 (Philippines):** For a breach involving sensitive personal information, such as health records, the controller must notify the NPC and affected data subjects within **72 hours of knowledge or reasonable belief** that a notifiable breach occurred. The SOC's role is to escalate quickly, record the discovery time, and give the DPO the evidence; the organization decides on notification.
* **HIPAA Breach Notification Rule (45 CFR 164.400-414):** applies only if the organization is a US covered entity or business associate, for example when it handles US patient data. An impermissible disclosure of PHI is presumed a breach unless a documented risk assessment shows a low probability of compromise. Notification to individuals is due without unreasonable delay and within 60 days, and the related documentation is retained for 6 years.
* **NIST SP 800-61 Rev. 3 (April 2025):** replaced Rev. 2 and aligns incident response with the CSF 2.0 Functions. This write-up is organized around detection and analysis, response (containment and escalation), and recommendations for recovery.
* **MITRE ATT&CK:** T1078 (Valid Accounts), T1114.003 (Email Forwarding Rule).

## Limitations
* Fictional scenario; no real telemetry, and no Sentinel, Entra ID, or Exchange access
* IP geolocation is approximate
* Regulatory notes are a general summary; check current requirements before relying on them
