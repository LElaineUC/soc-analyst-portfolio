# Network Traffic & Suspicious DNS/HTTP Packet Analysis (Wireshark)

## Objective
Capture and analyze live network traffic in **Wireshark** to establish a baseline for normal DNS resolution, TCP 3-way handshakes, and unencrypted HTTP communications, while documenting behavioral indicators used by SOC analysts to spot Command-and-Control (C2) beaconing.

---

## Lab Setup & Capture Summary
* **Tool Used:** Wireshark (v4.x with Npcap driver on Windows 11)
* **Interface:** Wi-Fi
* **Total Packets Captured:** `2,300` packets
* **Target Endpoints Tested:** `http://httpbin.org` (unencrypted HTTP baseline) and `https://wikipedia.org` (DNS & encrypted TLS/HTTPS baseline)

---

## Packet Inspection & Analysis Workflow

### 1. DNS Query & Response Inspection
Applied the `dns` display filter (`94` displayed packets, `4.1%` of capture) to trace domain name resolution for `httpbin.org`:
* **Query Packet (Frame 811):** `Standard query 0xb404 A httpbin.org`
* **Response Packet (Frame 813):** `Standard query response 0xb404 A httpbin.org A 54.172.45.38 A 44.209.237.184 A 3.221.253.123`
* **Findings:** The DNS resolver returned three load-balanced IPv4 `A` records (`54.172.45.38`, `44.209.237.184`, `3.221.253.123`), and the client selected `54.172.45.38` for the subsequent HTTP connection.

![Wireshark DNS Query and Response Filter](./screenshots/01-wireshark-dns-filter.png)

---

### 2. Unencrypted HTTP Stream Reconstruction
Filtered for HTTP traffic (`http`) and reconstructed the full session using **Follow > TCP Stream** (`tcp.stream eq 58`):
* **HTTP Request:** `GET / HTTP/1.1` to `Host: httpbin.org`
* **User-Agent Observed:** `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36`
* **Server Response:** `HTTP/1.1 200 OK` (`Content-Type: text/html; charset=utf-8`, `Content-Length: 8632`, `Date: Fri, 11 Dec 2026 01:05:32 GMT`)
* **Security Takeaway:** Because the session occurred over plaintext HTTP (Port `80`), all request headers, User-Agent strings, and HTML payloads were visible in cleartext—demonstrating why SOC analysts monitor unencrypted HTTP traffic for credential leaks and suspicious User-Agent strings.

![Wireshark Follow TCP Stream HTTP Conversation](./screenshots/02-wireshark-http-stream.png)

---

### 3. TCP 3-Way Handshake Verification
Filtered specifically for TCP traffic between the local host and `httpbin.org` (`ip.addr == 54.172.45.38 && tcp`) to verify session establishment:
* **Step 1 — SYN (Frame 821):** Local ephemeral port `59845` -> Destination port `80` (`[SYN] Seq=0 Win=65535`)
* **Step 2 — SYN, ACK (Frame 848):** Server port `80` -> Local port `59845` (`[SYN, ACK] Seq=0 Ack=1`)
* **Step 3 — ACK (Frame 849):** Local port `59845` -> Server port `80` (`[ACK] Seq=1 Ack=1`)
* **Findings:** Confirmed a standard, clean TCP 3-way handshake completing in `<10 ms` over destination port `80` (HTTP), contrasted against encrypted sessions running over destination port `443` (HTTPS).

![Wireshark TCP 3-Way Handshake](./screenshots/03-wireshark-tcp-handshake.png)

---

## SOC Threat Hunting: Spotting C2 Traffic in DNS & HTTP Logs
Establishing a normal browsing baseline makes anomalous Command-and-Control (C2) behavior stand out during packet triage:
1. **Periodic Beaconing Intervals:** Legitimate user browsing generates irregular bursts of requests, whereas C2 malware often calls back to an external IP on rigid, automated timers (e.g., an HTTP `GET` or `POST` every 60 seconds with minimal jitter).
2. **Anomalous or Empty User-Agent Strings:** Standard browsers send full strings like `Mozilla/5.0 ... Chrome/159.0.0.0`; C2 implants frequently use hardcoded, outdated, misspelled, or missing `User-Agent` headers.
3. **DNS Tunneling & DGA Domains:** Unusually long, high-entropy subdomains (e.g., `a8f92b7c1e.malicious-c2[.]com`), high volumes of `NXDOMAIN` responses, or excessive `TXT` record queries indicate data exfiltration or Domain Generation Algorithms (DGA).
4. **Direct-to-IP HTTP Traffic:** HTTP requests sent directly to a raw external IP address in the `Host:` header without a preceding DNS lookup often signal hardcoded C2 infrastructure.

---

## Escalation Criteria (Tier 1 SOC Judgment)
* **Benign Baseline (Close):** Expected user-initiated DNS resolutions and standard browser User-Agent traffic to verified domains.
* **Escalate to Tier 2 / Incident Response:** Outbound HTTP/DNS traffic exhibiting regular beaconing intervals to uncategorized external IPs, suspicious non-browser User-Agent strings originating from background system processes, or high-entropy DNS tunneling queries.
