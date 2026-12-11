# Phishing Email Triage & IOC Investigation

## Objective
Conduct a Tier 1 SOC phishing investigation by analyzing raw email headers, verifying sender authentication records (SPF, DKIM, DMARC), decoding and defanging obfuscated Indicators of Compromise (IOCs), checking threat intelligence reputation, and mapping attacker behavior to the MITRE ATT&CK framework.

---

## Scenario & Alert Summary
* **Alert Source:** User-Reported Suspicious Email (`[URGENT] Unusual Sign-In Activity Detected - Verify Account Within 2 Hours`)
* **Claimed Sender:** `Microsoft 365 Security Team <security@microsoft.com>`
* **Actual Return-Path / Reply-To:** `micr0soft-sec-update.com` (Typosquatted domain substituting `0` for `o`)
* **Verdict:** **True Positive — Credential Harvesting Phishing Attempt**

---

## Investigation Workflow & Tools Used

### 1. Email Header & Authentication Analysis (MXToolbox)
Parsed the raw SMTP headers using **MXToolbox Email Header Analyzer** to trace the originating mail server and verify domain authentication controls:
* **Originating Sender IP:** `185.220.101.42`
* **SPF Result:** `Fail` (Sending IP is not authorized to send on behalf of `microsoft.com`)
* **DKIM Result:** `None` (No cryptographic signature present)
* **DMARC Result:** `Fail` (Domain alignment failed against `p=REJECT` policy)

![MXToolbox Email Header Analysis](./screenshots/01-mxtoolbox-headers.png)

---

### 2. Payload Decoding & IOC Defanging (CyberChef)
Extracted the Base64-encoded string embedded in the email body (`aHR0cDovL21pY3Iwc29mdC1zZWMtdXBkYXRlLmNvbS9sb2dpbi92ZXJpZnkucGhw`) and applied a two-step **CyberChef** recipe (`From Base64` + `Defang URL`) to safely inspect the destination without triggering an accidental web request:
* **Defanged Malicious URL:** `hxxp://micr0soft-sec-update[.]com/login/verify[.]php`
* **Indicators Identified:** Unencrypted HTTP protocol (`hxxp://`), lookalike typosquatted domain, and credential-harvesting path (`/login/verify.php`).

![CyberChef Base64 Decode and URL Defang](./screenshots/02-cyberchef-decode-defang.png)

---

### 3. Threat Intelligence & IP Reputation Lookup (VirusTotal)
Queried the originating sender IP (`185.220.101.42`, subnet `185.220.101.0/24`) in **VirusTotal** to check historical abuse reports and network ownership:
* **VirusTotal Detections:** `15/92` security vendors flagged this IP address as malicious/suspicious.
* **Infrastructure Context:** `AS 60729` (`Stiftung Erneuerbare Freiheit`), Network Name: `TOR-EXIT` — A public Tor exit node frequently abused for anonymized reconnaissance and unauthorized phishing delivery, confirming it is not legitimate Microsoft infrastructure.

![VirusTotal IP Reputation Lookup](./screenshots/03-virustotal-ip-lookup.png)

---

### 4. Adversarial Behavior Mapping (MITRE ATT&CK)
Mapped the observed tactics and techniques to the **MITRE ATT&CK Enterprise Framework** to standardize threat reporting:
* **Tactic:** Initial Access (`TA0001`)
* **Technique:** Phishing — Spearphishing Link (`T1566.002`)
* **Social Engineering Lure:** Urgency-driven account suspension threat impersonating a trusted brand.

![MITRE ATT&CK T1566.002 Mapping](./screenshots/04-mitre-attack-mapping.png)

---

## Extracted Indicators of Compromise (IOCs)

| **Indicator Type** | **Defanged Value** | **Context / Notes** |
|---|---|---|
| **Sender IP** | `185.220.101[.]42` | Originating SMTP relay (`AS 60729` / `TOR-EXIT`) in `Received` header |
| **Sender Domain** | `micr0soft-sec-update[.]com` | Typosquatted domain used in `Return-Path` and `Reply-To` |
| **Malicious URL** | `hxxp://micr0soft-sec-update[.]com/login/verify[.]php` | Base64-encoded credential harvesting link |

---

## Containment & Escalation Actions (Tier 1 SOC Response)
1. **Email Purge & Block:** Search mail gateway logs for any other recipients who received messages from `185.220.101[.]42` or `micr0soft-sec-update[.]com`, purge them from user inboxes, and add the sender domain and IP to the blocklist.
2. **Proxy / Firewall Telemetry Check:** Query web proxy and DNS logs to verify whether any internal host resolved `micr0soft-sec-update[.]com` or visited `/login/verify.php`.
3. **Escalation Criteria:** Close as **Contained** if zero users clicked the link; immediately **escalate to Tier 2 Incident Response** for forced password reset, MFA session revocation, and endpoint triage if proxy logs confirm a click or credential submission.
