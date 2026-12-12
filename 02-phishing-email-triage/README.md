# Phishing Email Triage & IOC Investigation

> **Scenario note:** The email in this write-up is a **simulated phishing email I built for practice**. The domain `micr0soft-sec-update[.]com` is fictional and was never visited or queried. The sender IP `185.220.101[.]42` is a real public Tor exit relay that I used only to practice reputation lookups; it has no connection to this fictional email.

| Ticket | Details |
|---|---|
| **Ticket ID** | PHISH-SIM-001 |
| **Date** | DEC/12/2026 |
| **Analyst** | Liza Cawas |
| **Status** | Simulated; escalation decision documented below |

## Objective
Practice a Tier 1 SOC phishing investigation: analyze raw email headers, check sender authentication (SPF, DKIM, DMARC), decode and defang an obfuscated URL, check IP reputation, and map the behavior to MITRE ATT&CK.

---

## Scenario & Alert Summary
* **Alert source:** Simulated user report: `[URGENT] Unusual Sign-In Activity Detected - Verify Account Within 2 Hours`
* **Claimed sender:** `Microsoft 365 Security Team <security@microsoft[.]com>`
* **Return-Path / Reply-To (in the crafted headers):** `micr0soft-sec-update[.]com` (lookalike domain using `0` instead of `o`)
* **Verdict:** Malicious phishing (simulated), suspected credential harvesting
* **Confidence:** High, based on failed email authentication, a lookalike domain, and an urgent lure. The landing page was not visited, so credential harvesting is inferred from the lure and URL path.

---

## Investigation Workflow & Tools Used

### 1. Header & Authentication Analysis (MXToolbox)
Parsed the raw headers with the MXToolbox Email Header Analyzer:
* **Relay host / IP:** `mail-relay04.micr0soft-sec-update[.]com` / `185.220.101[.]42`
* **DMARC Compliant:** Fail
* **SPF Authenticated:** Fail, because the sending IP isn't authorized for the Return-Path domain
* **SPF Alignment:** Fail, because the Return-Path domain doesn't match the visible From domain (`microsoft[.]com`)
* **DKIM Authenticated / Alignment:** Fail

![MXToolbox Email Header Analysis](./screenshots/01-mxtoolbox-headers.png)

---

### 2. URL Decoding & Defanging (CyberChef)
Decoded the Base64 string in the email body (`aHR0cDovL21pY3Iwc29mdC1zZWMtdXBkYXRlLmNvbS9sb2dpbi92ZXJpZnkucGhw`) with a CyberChef recipe (`From Base64` then `Defang URL`), so no web request was made:
* **Defanged URL:** `hxxp[://]micr0soft-sec-update[.]com/login/verify[.]php`
* **Indicators:** plain HTTP (no TLS), a lookalike domain, and a login-themed path (`/login/verify.php`)

![CyberChef Base64 Decode and URL Defang](./screenshots/02-cyberchef-decode-defang.png)

---

### 3. IP Reputation (VirusTotal)
Looked up the sending IP in VirusTotal (as of [date you ran it]):
* **Detections:** 15/92 vendors flagged it as malicious or suspicious
* **Network:** AS 60729 (Stiftung Erneuerbare Freiheit), Germany, RIPE NCC
* **Tags:** `tor`, `suspicious-udp`
* **Interpretation:** A Tor exit node isn't typical for Microsoft's own mail infrastructure. That adds suspicion, but it isn't proof of malicious intent by itself, since Tor is also used for legitimate privacy. The verdict rests mainly on the failed authentication, the lookalike domain, and the urgent lure.

![VirusTotal IP Reputation Lookup](./screenshots/03-virustotal-ip-lookup.png)

---

### 4. MITRE ATT&CK Mapping
* **Tactic:** Initial Access (`TA0001`)
* **Technique:** Phishing: Spearphishing Link (`T1566.002`)
* **Lure:** urgency-driven account threat impersonating a trusted brand
* **Why this one:** the email carries a malicious link and no attachment, so not `T1566.001`

![MITRE ATT&CK T1566.002](./screenshots/04-mitre-attack-mapping.png)

---

## Extracted Indicators of Compromise (IOCs)

| **Type** | **Defanged Value** | **Notes** |
|---|---|---|
| Sender IP | `185.220.101[.]42` | Relay in the `Received` header; real public Tor exit, used for practice |
| Relay host | `mail-relay04.micr0soft-sec-update[.]com` | Hostname in the relay hop |
| Sender domain | `micr0soft-sec-update[.]com` | Fictional lookalike domain |
| URL | `hxxp[://]micr0soft-sec-update[.]com/login/verify[.]php` | Base64-encoded link in the body |

---

## Recommended Actions (not performed; this is a simulation)
1. **Purge and block:** search mail gateway logs for other recipients from the sender IP or domain, remove those messages, and block the domain and IP.
2. **Check telemetry:** query proxy and DNS logs to see if any host resolved the domain or requested `/login/verify.php`.
3. **Escalation:** if no clicks are found, close as contained. If logs show a click or credential entry, escalate to Tier 2 for a forced password reset, session revocation, and endpoint triage.
4. **Notify the reporting user:** confirm the email is malicious and tell them not to interact with it.

**In a real case I would also** check the domain's age and registration (WHOIS) and its reputation (VirusTotal or urlscan.io), without visiting it.

---

## Limitations
* Synthetic email; no real mail gateway, proxy, or DNS logs
* Domain not looked up (fictional)
* The Tor exit IP is real but unrelated to this scenario
* The landing page was never opened
