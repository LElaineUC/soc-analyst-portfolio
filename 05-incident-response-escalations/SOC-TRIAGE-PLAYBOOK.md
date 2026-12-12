Authorship note: written by me as a portfolio exercise, modeled on common account-takeover practice, and not taken from an employer.

# Tier 1 SOC Standard Operating Procedure (SOP): Account Takeover & Impossible Travel

## 1. Alert Trigger & Scope
* **Alert Name:** `IDENTITY-04: Impossible Travel Login Followed by Suspicious Inbox Rule`
* **Severity:** High
* **MITRE ATT&CK:** T1078 (Valid Accounts), T1114.003 (Email Forwarding Rule)

## 2. Tier 1 Triage Checklist (First 15 Minutes)
1. **Validate Baseline Context:** Compare the anomalous login timestamp and geolocation against the user's known corporate VPN IPs, standard working hours, and approved HR travel logs.
2. **Enrich Source IP:** Check the source IP in **AbuseIPDB** and **VirusTotal** for anonymizing infrastructure (Tor exit nodes, commercial VPNs, or known brute-force ASN ranges).
3. **Audit Post-Login Actions:** Review Azure AD / Entra ID audit logs and Exchange Online mailbox logs within 30 minutes of the anomalous sign-in for:
   * Creation of hidden inbox forwarding/deletion rules (`New-InboxRule`).
   * MFA method modifications or new device registrations.
   * Bulk file downloads from SharePoint/OneDrive containing PII or Protected Health Information (PHI).
4. **Preserve evidence:** Before removing a rule or disabling an account, export the rule details, sign-in logs, and a message trace for the relevant window.
   

## 3. Tier 1 -> Tier 2 Escalation Criteria
**Escalate immediately to **Tier 2 Incident Response** (and notify the **Data Privacy Officer / Compliance Team** if regulated healthcare or employee records are exposed) when **any** of the following conditions are met:
* Anomalous login originates from a high-risk/Tor IP and is followed by mailbox rule manipulation.
* The compromised account belongs to an executive, IT administrator, or healthcare/compliance records custodian.
* Evidence indicates potential unauthorized access to PII/PHI (triggering regulatory breach-notification clocks such as the **Philippine Data Privacy Act of 2012 [RA 10173]** or **HIPAA**).

**Close as **false positive** when: 
* the IP is a known corporate VPN or approved travel.
* the user confirms the sign-in out of band.
* MFA was satisfied from a registered device.
* there are no new inbox rules, MFA changes, or bulk downloads

## IMPORTANT: Document the evidence before closing.
