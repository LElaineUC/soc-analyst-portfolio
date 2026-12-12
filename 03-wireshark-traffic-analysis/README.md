# Network Traffic Baseline: DNS, TCP Handshake & HTTP (Wireshark)

> **Scope note:** All traffic was captured on my own Windows 11 machine. Network identifiers in the screenshots have been redacted, and the packet capture file is not published.

## Objective
Capture live traffic in Wireshark to baseline normal DNS resolution, TCP connection setup, and a plaintext HTTP request, and to document common indicators SOC analysts use to recognize C2 beaconing.

---

## Lab Setup & Capture Summary
* **Tool:** Wireshark v4.x with Npcap on Windows 11
* **Interface:** Wi-Fi
* **Total packets captured:** 2,300
* **Target tested:** `http://httpbin.org` (plaintext HTTP baseline)

---

## 1. DNS Query & Response
Applied the `dns` display filter (94 packets displayed, 4.1% of the capture):
* **Query (Frame 811):** `Standard query A httpbin.org`
* **Response (Frame 815):** returned three A records: `54.172.45.38`, `44.209.237.184`, `3.221.253.123`
* The client then connected to `54.172.45.38`.
* Some lookups in the capture returned "No such name". I did not investigate these.

![DNS filter](./screenshots/01-wireshark-dns-filter.png)

---

## 2. TCP Connection Setup
Filtered with `ip.addr == 54.172.45.38 && tcp`:
* The screenshot shows a SYN (Frame 821) from local port 59845 to destination port 80, and the completing ACK (Frame 849), about **233 ms** later (17.972 s to 18.205 s).
* A standard 3-way handshake is SYN, then SYN-ACK, then ACK. The SYN-ACK between these frames is not shown in this screenshot.
* This is one of several parallel connections my browser opened to the same server, so it isn't necessarily the connection used for the HTTP stream in section 3.

![TCP handshake](./screenshots/03-wireshark-tcp-handshake.png)

---

## 3. Plaintext HTTP Stream
Followed a TCP stream (`tcp.stream eq 58`):
* **Request:** `GET / HTTP/1.1`, `Host: httpbin.org`
* **User-Agent:** `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36`
* **Response:** `HTTP/1.1 200 OK`, `content-type: text/html; charset=utf-8`, `content-length: 8632`
* **Takeaway:** because this was plaintext HTTP on port 80, the headers and page content were readable in the capture. This is why analysts watch unencrypted HTTP for exposed credentials and unusual User-Agents.

![HTTP stream](./screenshots/02-wireshark-http-stream.png)

---

## 4. Reference: Common C2 Indicators (general SOC knowledge, not findings from my capture)
1. **Regular intervals:** repeated requests on a fixed timer, often with a little jitter
2. **Unusual User-Agents:** missing, outdated, or non-browser strings
3. **DNS tunneling or DGA domains:** long random-looking subdomains, many NXDOMAIN replies, heavy TXT queries
4. **Direct-to-IP HTTP:** requests to a raw IP with no preceding DNS lookup

## Escalation Notes (Tier 1)
* **Close:** expected user-driven traffic to known domains with browser User-Agents.
* **Escalate to Tier 2:** fixed-interval outbound traffic to an uncategorized destination, non-browser User-Agents from background processes, or high-entropy DNS queries.
* **False positives:** updaters, telemetry, and monitoring agents also call home on timers. Check the process, destination reputation, and payload before escalating.

## Limitations
* Single machine, benign traffic only
* No C2 traffic or malware sample was captured; section 4 is reference material
* One capture, so no statistical baseline
