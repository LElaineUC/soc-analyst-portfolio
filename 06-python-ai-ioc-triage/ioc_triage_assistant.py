import os
import time
import requests

# --- CONFIGURATION ---
# Replace with placeholders BEFORE uploading to GitHub!
VT_API_KEY = os.getenv("VT_API_KEY", "0f3fe996db96d9929c4ff6b72d6992d5824077aba20b1a597fb809ad00376825")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "AQ.Ab8RN6IfjaqRicaaTTsr5Vg0WINewjMUvctO_OqGC2JyNjcivw")

INPUT_FILE = "suspicious_ips.txt"
OUTPUT_REPORT = "triage_report.md"


def check_virustotal(ip_address):
    """Queries VirusTotal API v3 for IP reputation statistics."""
    vt_base = "".join(["https://www.", "virustotal.com", "/api/v3/ip_addresses/"])
    url = f"{vt_base}{ip_address}"
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(url, headers=headers, timeout=15)

    if response.status_code == 200:
        data = response.json()
        attributes = data["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())
        owner = attributes.get("as_owner", "Unknown ASN")
        country = attributes.get("country", "Unknown")
        return {
            "ip": ip_address,
            "malicious": malicious,
            "suspicious": suspicious,
            "total": total,
            "owner": owner,
            "country": country,
        }
    else:
        return {"ip": ip_address, "error": f"HTTP {response.status_code}"}


def generate_ai_triage_note(vt_result):
    """Uses Google Gemini API to draft a concise Tier 1 SOC analyst ticket summary."""
    if "error" in vt_result:
        return "Unable to enrich IOC due to API lookup error."

    gemini_base = "".join(["https://generativelanguage.", "googleapis.com", "/v1beta/models/gemini-2.5-flash:generateContent?key="])
    url = f"{gemini_base}{GEMINI_API_KEY}"
    prompt = (
        f"You are a Tier 1 SOC Analyst. Write a concise, objective 2-sentence ticket triage note "
        f"and recommended action for this IP enrichment result:\n"
        f"IP: {vt_result['ip']}, Malicious Detections: {vt_result['malicious']}/{vt_result['total']}, "
        f"Suspicious: {vt_result['suspicious']}, ASN Owner: {vt_result['owner']}, Country: {vt_result['country']}."
    )
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    response = requests.post(url, json=payload, timeout=20)

    if response.status_code == 200:
        data = response.json()
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    else:
        return f"AI summary unavailable (HTTP {response.status_code}). Manual review required."


def main():
    print("[*] Starting Automated IOC Enrichment & AI Triage...")
    with open(INPUT_FILE, "r", encoding="utf-8") as file:
        ips = [line.strip() for line in file if line.strip()]

    report_lines = [
        "# Automated Tier 1 SOC IOC Triage Report\n",
        "| Indicator (IP) | VT Detections | ASN / Owner | Country | AI-Assisted Tier 1 Triage Note |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]

    for index, ip in enumerate(ips):
        print(f"[+] Querying VirusTotal & Gemini AI for: {ip}...")
        vt_data = check_virustotal(ip)
        ai_note = generate_ai_triage_note(vt_data).replace("\n", " ")

        if "error" not in vt_data:
            score = f"{vt_data['malicious']}/{vt_data['total']}"
            row = f"| `{ip}` | **{score}** | {vt_data['owner']} | {vt_data['country']} | {ai_note} |"
        else:
            row = f"| `{ip}` | Error | N/A | N/A | {vt_data['error']} |"

        report_lines.append(row)

        # Pause 16 seconds between requests to respect VirusTotal's free 4-requests/minute limit
        if index < len(ips) - 1:
            time.sleep(16)

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as out_file:
        out_file.write("\n".join(report_lines) + "\n")

    print(f"[✔] Triage complete! Report saved to {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
