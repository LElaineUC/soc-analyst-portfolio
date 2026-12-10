# Failed Logon Analysis (Windows Event ID 4625)

## Objective
Simulate, detect, and triage failed authentication attempts (`Event ID 4625`) on a Windows 11 endpoint using both Event Viewer and PowerShell, practicing recognition of brute-force and password-spraying patterns.

---

## Methodology & Lab Setup
To safely generate authentication telemetry without risking an account lockout on my primary profile, I used an elevated Command Prompt on my local Windows 11 workstation to attempt SMB/IPC$ connections with non-existent test accounts:

```cmd
net use \\localhost\IPC$ /user:fakeuser1 WrongPass123
net use \\localhost\IPC$ /user:fakeuser2 WrongPass123
net use \\localhost\IPC$ /user:admin_test WrongPass123
net use \\localhost\IPC$ /user:svc_backup WrongPass123
```

---

## Where I Looked (Detection & Triage Tools)

### 1. Windows Event Viewer (GUI)
Filtered `Windows Logs > Security` by `Event ID 4625` to inspect full event metadata, logon types, and failure status codes.

![Filtered Event ID 4625 Logs in Event Viewer](./screenshots/01-event-viewer-filter.png)

### 2. Event Properties Inspection
Examined an individual `4625` event (`svc_backup`) to verify the targeted account name, logon type, failure reason, and source IP address.

![Event ID 4625 General Properties Details](./screenshots/02-event-4625-details.png)

### 3. Windows PowerShell (CLI)
Queried the Security event log programmatically using `Get-WinEvent` to verify event timestamps and calculate total alert volume (`253` total historical `4625` events logged on the host, isolating the simulated test events at the top of the log).

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} | Select-Object TimeCreated, Id | Format-Table
(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625}).Count
```

![PowerShell Get-WinEvent Timestamps Output](./screenshots/03-powershell-query-1.png)

![PowerShell Get-WinEvent Total Count Output](./screenshots/03-powershell-query-2.png)



---

## Findings
* **Total Failed Logon Events (`4625`):** `253` total historical events in the Security log (`4` simulated test events analyzed in the primary run, plus `4` earlier practice runs)
* **Time Range (Primary Test Run):** `12/11/2026 5:21:22 AM – 12/11/2026 5:22:22 AM` (60-second window)
* **Targeted Accounts:** `fakeuser1`, `fakeuser2`, `admin_test`, `svc_backup`
* **Logon Type:** `3` (Network — triggered via `\\localhost\IPC$` SMB share request)
* **Failure Reason:** `Unknown user name or bad password.` (`Status: 0xC000006D` / `Sub Status: 0xC0000064` — non-existent user account)
* **Authentication Protocol:** `NTLM` (`NtLmSsp`)
* **Source Network Address:** `::1` (IPv6 Loopback / Localhost)


* **Remarks: The remaining 245 events were not investigated in this run; grouping them by account, logon type, and source is my next step.

  
---

## What a Brute-Force Pattern Would Look Like
While these events were benign local tests, an actual credential attack in a production environment would exhibit distinct behavioral indicators:
* **High Volume in a Short Time Window:** Dozens or hundreds of `Event ID 4625` entries occurring within seconds or minutes rather than isolated user typos.
* **Single or Concentrated Source IP:** Repeated failures originating from one external IP address or an unauthorized internal workstation.
* **Account Targeting Pattern:**
  * *Brute-Force:* Many password attempts against a **single** high-value account (e.g., `Administrator`).
  * *Password Spraying:* A few common passwords tested across **many** distinct usernames (similar to `fakeuser1`, `fakeuser2`, `admin_test`, `svc_backup`) to avoid triggering account lockout policies.
* **Critical Pivot (`4625` followed by `4624`):** A burst of `4625` failures immediately followed by an **`Event ID 4624` (Successful Logon)** from the same source IP—indicating the attacker guessed a valid password and compromised the account.

---

## What I Would Escalate and Why
In a Tier 1 SOC role, I would **close this specific lab activity as benign/expected** because the source address is loopback (`::1`) and matches authorized testing. However, I would immediately **escalate to Tier 2 / Incident Response** if production logs showed:
1. **Compromise Confirmation (`4625` -> `4624`):** A spike of failed logons followed by a successful logon (`Event ID 4624`) from an unrecognized or external IP, which indicates active unauthorized access.
2. **Privileged or Service Account Targeting:** Repeated failed logons against Domain Admins, local `Administrator`, or critical service accounts (`svc_*`), which carry high blast-radius risk.
3. **Lateral Movement Indicators:** Internal workstations generating `Logon Type 3` (Network) or `Logon Type 10` (RemoteInteractive/RDP) failures across multiple internal hosts.

---

## What I'd Do Next
* **SIEM Ingestion & Alerting:** Ingest Windows Security Event Logs into a SIEM such as **Splunk** and build a correlation rule alerting on `>5` failed logons (`Event ID 4625`) from a single source within 60 seconds.
* **Account Lockout Correlation:** Pair `Event ID 4625` monitoring with `Event ID 4740` (User Account Locked Out) to track whether brute-force attempts are causing denial-of-service lockouts for legitimate users.


## Limitations
* single machine
* simulated activity with non-existent accounts
* manual analysis with no SIEM yet
* no production baseline
* 
