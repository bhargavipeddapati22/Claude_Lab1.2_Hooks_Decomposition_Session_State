import os
import httpx

api_key = os.getenv("ANTHROPIC_API_KEY")
base_url = "https://api.anthropic.com/v1"

TRIAGE_BRANCHES = {
    "phishing": """You are a phishing incident specialist. Your role is to identify the attack vector, isolate compromised mailboxes, preserve email artifacts, and escalate if credentials were harvested or MFA was bypassed. Containment: block sender/domain, reset passwords, revoke sessions. Evidence: capture email headers, payload, user actions. Escalate if C-suite or admin accounts are affected.""",
    "malware": """You are a malware forensics analyst. Your role is to identify the malware family, isolate infected hosts, collect memory/disk artifacts, and determine if lateral movement occurred. Containment: quarantine endpoints, kill processes, block C2 domains. Evidence: capture binaries, memory dumps, execution timelines. Escalate if ransomware or wiper activity detected.""",
    "lateral_movement": """You are a network intrusion analyst specializing in privilege escalation and lateral spread. Your role is to map the attack path, identify compromised accounts, block pivot routes, and assess persistence mechanisms. Containment: revoke compromised credentials, isolate subnets, block inter-host communication. Evidence: capture logs, session artifacts, lateral movement tools. Escalate if domain admin or backup systems are compromised.""",
    "data_exfiltration": """You are a data-loss prevention specialist. Your role is to verify what data left the network, where it went, assess sensitivity, and initiate legal holds if needed. Containment: block destination IPs/domains, revoke credentials, monitor for re-access. Evidence: capture network logs, file hashes, user queries. Escalate immediately if PII, trade secrets, or regulated data exfiltrated.""",
    "brute_force": """You are an access control analyst specializing in credential attacks. Your role is to identify targeted accounts, assess password policy weaknesses, block attack sources, and detect successful compromises. Containment: reset targeted accounts, enable MFA, rate-limit login attempts. Evidence: capture failed/successful login patterns, source IPs, tools used. Escalate if credentials for privileged accounts were compromised.""",
    "false_positive": """You are a triage analyst focused on reducing alert noise. Your role is to distinguish legitimate activity from true incidents by examining context, user behavior, and business justification. Document benign explanations, update detection tuning, and recommend alert suppression only when fully justified. Escalate if uncertain rather than dismiss.""",
}



def ask_claude(system, user, max_tokens, model="claude-haiku-4-5-20251001"):
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [
            {
                "role": "user",
                "content": user,
            }
        ],
    }

    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }

    client = httpx.Client(timeout=120)
    response = client.post(f"{base_url}/messages", json=payload, headers=headers)
    response.raise_for_status()
    result = response.json()
    client.close()

    return result["content"][0]["text"].strip()


def classify_alert(alert_text):
    system_prompt = """You are a triage classifier. Respond with ONLY ONE WORD: one of phishing, malware, lateral_movement, data_exfiltration, brute_force, or false_positive. No explanation, no punctuation, just the word."""
    result = ask_claude(
        system=system_prompt,
        user=alert_text,
        max_tokens=10,
    )
    label = result.lower().strip()
    valid_labels = set(TRIAGE_BRANCHES.keys())
    if label not in valid_labels:
        return "false_positive"
    return label


def run_adaptive_triage(alert_text):
    branch = classify_alert(alert_text)
    specialist_prompt = TRIAGE_BRANCHES[branch]
    answer = ask_claude(
        system=specialist_prompt,
        user=alert_text,
        max_tokens=2000,
    )
    return {
        "branch": branch,
        "answer": answer,
    }


def run_fixed_intel_digest(overnight_feed, asset_inventory):
    # Step 1: Extract IoCs
    extract_iocs_system = """Extract every indicator of compromise from the feed as a JSON list of {type, value, context} objects where type is one of ip/hash/domain/cve. Return ONLY the JSON array, no other text."""
    iocs = ask_claude(
        system=extract_iocs_system,
        user=overnight_feed,
        max_tokens=2000,
    )

    # Step 2: Enrich - match IoCs against asset inventory
    enrich_system = """List every indicator of compromise (IoC) from the provided list that matches something NorthGate Capital owns or uses. For each match, provide one bullet with: the IoC value, the asset name, and why it matches."""
    enrich_user = f"IoCs:\n{iocs}\n\nNorthGate Asset Inventory:\n{asset_inventory}"
    matches = ask_claude(
        system=enrich_system,
        user=enrich_user,
        max_tokens=2000,
    )

    # Step 3: Executive Brief
    exec_brief_system = """Write a three-bullet executive brief for the SOC manager's 08:00 standup. Each bullet must name the affected asset and recommend the next action. Be concise and actionable."""
    exec_brief_user = f"IoCs:\n{iocs}\n\nMatches to NorthGate Assets:\n{matches}"
    exec_brief = ask_claude(
        system=exec_brief_system,
        user=exec_brief_user,
        max_tokens=500,
    )

    return {
        "iocs": iocs,
        "matches": matches,
        "exec_brief": exec_brief,
    }


if __name__ == "__main__":
    # Test 1: Fixed Intel Digest
    overnight_feed = """
    Threat Intelligence Feed - Overnight Report:
    - IP 203.0.113.45 detected in botnet C2 communications
    - Domain malware-distribution.net flagged in 5 VirusTotal detections
    - Hash 5d41402abc4b2a76b9719d911017c592 associated with AgentTesla stealer
    - Domain phishing-portal.xyz used in credential harvesting campaign targeting finance sector
    """

    asset_inventory = """
    NorthGate Capital Assets:
    - Trading systems: 203.0.113.0/24 (trading-prod-01, trading-prod-02, trading-prod-03)
    - Research workstations: 192.0.2.0/25 (research-analyst-laptop-01 through 20)
    - Executive laptops: exec-laptop-ceo, exec-laptop-cfo, exec-laptop-ciso
    - Market data relay: market-data-relay-01, market-data-relay-02
    """

    print("=== FIXED INTEL DIGEST ===")
    digest_result = run_fixed_intel_digest(overnight_feed, asset_inventory)
    print(f"IoCs:\n{digest_result['iocs']}\n")
    print(f"Matches:\n{digest_result['matches']}\n")
    print(f"Executive Brief:\n{digest_result['exec_brief']}\n")

    # Test 2: Adaptive Triage - Three alerts
    print("\n=== ADAPTIVE TRIAGE ===\n")

    # Alert 1: Data Exfiltration
    alert_exfil = "Alert NG-2027-1142: Research-analyst-laptop-04 transferred 8.3 GB to external IP [REDACTED_IPV4_ADDRESS_6] overnight. Unusual for this user. Timeline shows access to proprietary trading models folder 2 hours before transfer."
    print("Alert 1 (Data Exfiltration):")
    result1 = run_adaptive_triage(alert_exfil)
    print(f"Branch: {result1['branch']}")
    print(f"Analysis:\n{result1['answer']}\n")

    # Alert 2: Phishing
    alert_phishing = "User reported a suspicious email claiming to be from NorthGate IT asking them to reset their O365 password via a link to northgate-secure.com (not northgate.com). User clicked the link but did not enter credentials."
    print("Alert 2 (Phishing):")
    result2 = run_adaptive_triage(alert_phishing)
    print(f"Branch: {result2['branch']}")
    print(f"Analysis:\n{result2['answer']}\n")

    # Alert 3: Brute Force
    alert_bruteforce = "VPN gateway log analysis: 200 failed SSH login attempts against the gateway from IP 198.51.100.99 over 3 minutes, targeting 15 different usernames. Followed by one successful login as 'jsmith' at 02:47 UTC."
    print("Alert 3 (Brute Force):")
    result3 = run_adaptive_triage(alert_bruteforce)
    print(f"Branch: {result3['branch']}")
    print(f"Analysis:\n{result3['answer']}\n")
