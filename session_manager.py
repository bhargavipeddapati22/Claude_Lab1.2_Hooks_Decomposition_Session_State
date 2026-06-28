import os
import json
import uuid
import httpx

api_key = os.getenv("ANTHROPIC_API_KEY")
base_url = "https://api.anthropic.com/v1"

SESSIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sessions")


def new_session():
    return {
        "id": uuid.uuid4().hex[:6],
        "parent_id": None,
        "messages": [],
        "summary": "",
    }


def add_user(session, text):
    session["messages"].append({"role": "user", "content": text})


def add_assistant(session, text):
    session["messages"].append({"role": "assistant", "content": text})


def save_session(session):
    os.makedirs(SESSIONS_DIR, exist_ok=True)
    file_path = os.path.join(SESSIONS_DIR, f"{session['id']}.json")
    with open(file_path, "w") as f:
        json.dump(session, f, indent=2)
    print(f"Saved session {session['id']} with {len(session['messages'])} messages")
    return file_path


def resume_session(session_id):
    file_path = os.path.join(SESSIONS_DIR, f"{session_id}.json")
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Session '{session_id}' not found at {file_path}")
    with open(file_path, "r") as f:
        return json.load(f)


def fork_session(parent):
    child = new_session()
    # Create a new list from parent's messages, not a direct reference.
    # If we assigned directly, parent and child would mutate together.
    child["messages"] = list(parent["messages"])
    child["parent_id"] = parent["id"]
    return child


def summarize_session(session, keep_recent=2):
    messages = session["messages"]
    older = messages[:-keep_recent] if len(messages) > keep_recent else []
    recent = messages[-keep_recent:] if len(messages) > 0 else []

    # Build transcript from older messages
    transcript = "\n".join(
        f"{msg['role']}: {msg['content']}" for msg in older
    )

    # Call Claude to summarize
    system_prompt = """Summarize this conversation transcript into EXACTLY three labeled sections:

DECISIONS: - List key decisions made or actions decided upon
FACTS: - List important facts, assets, indicators, and concrete values (IPs, hostnames, usernames, hashes, alert IDs, etc.) — never drop these
OPEN: - List unresolved questions or pending actions

Be concise but preserve all concrete values and identifiers."""

    payload = {
        "model": "claude-haiku-4-5-20251001",
        "max_tokens": 1000,
        "system": system_prompt,
        "messages": [
            {
                "role": "user",
                "content": f"Summarize this transcript:\n\n{transcript}",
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

    # Update session in place
    session["messages"] = recent
    session["summary"] = result["content"][0]["text"].strip()


if __name__ == "__main__":
    print("=" * 60)
    print("DEMO 1: Save & Resume (Shift Handoff)")
    print("=" * 60)

    # Sarah Chen, Tier-1, night shift at 02:47 EST
    session = new_session()
    add_user(
        session,
        "Alert NG-2027-1142 opened at 02:47 EST. Research-analyst-laptop-04 transferred 8.3 GB to [REDACTED_IPV4_ADDRESS_6] overnight. User is on night shift research team.",
    )
    add_assistant(
        session,
        "SIEM query confirms 8.3 GB transfer from research-analyst-laptop-04 to [REDACTED_IPV4_ADDRESS_6] between 00:30-02:15 UTC. Badge swipe data: user left office at 18:22 EST, no VPN session logged during transfer window. Leading hypothesis: either insider threat (access credentials) or remote compromise without VPN proxy.",
    )
    saved_path = save_session(session)
    session_id = session["id"]
    print(f"Session saved with id: {session_id}\n")

    # Simulate shift ending - delete variable
    del session
    print("(Simulating shift end - session variable deleted)\n")

    # Mike Torres, Tier-2, day shift at 08:00
    print("Mike Torres picking up at 08:00 EST...")
    resumed = resume_session(session_id)
    print(f"Resumed session {resumed['id']}:")
    for msg in resumed["messages"]:
        print(f"  {msg['role'].upper()}: {msg['content'][:80]}...")
    print()

    print("=" * 60)
    print("DEMO 2: Fork (Branching Investigation)")
    print("=" * 60)

    # Load parent session again
    parent = resume_session(session_id)
    print(f"Parent session {parent['id']} has {len(parent['messages'])} messages\n")

    # Branch A: Insider threat
    branch_a = fork_session(parent)
    add_user(
        branch_a,
        "Pursuing insider-threat hypothesis. Check HR records for recent departures, disciplinary actions, or role changes. Cross-reference with data access logs. If match found, escalate to security team immediately.",
    )
    save_session(branch_a)
    print(f"Branch A (Insider Threat): id={branch_a['id']}, parent={branch_a['parent_id']}, messages={len(branch_a['messages'])}")

    # Branch B: External APT
    branch_b = fork_session(parent)
    add_user(
        branch_b,
        "Pursuing external-APT hypothesis. Capture memory image of research-analyst-laptop-04 immediately (SHA256: a8f7c9d2e1b4f6a3c5d8e2f9g1h3i5j7). Build full process tree from timestamp 00:30 UTC. Check for persistence mechanisms (scheduled tasks, registry, WMI subscriptions). Coordinate with endpoint team.",
    )
    save_session(branch_b)
    print(f"Branch B (External APT): id={branch_b['id']}, parent={branch_b['parent_id']}, messages={len(branch_b['messages'])}")
    print(f"Both branches share parent_id={branch_a['parent_id']}, but have different hypotheses\n")

    print("=" * 60)
    print("DEMO 3: Summarize (Context Window Management)")
    print("=" * 60)

    # Create session with 8+ messages
    long_session = new_session()
    add_user(long_session, "Memory image collection started for research-analyst-laptop-04")
    add_assistant(long_session, "Initiated memory acquisition. Image size: 16 GB. Hash (SHA256): a8f7c9d2e1b4f6a3c5d8e2f9g1h3i5j7")
    add_user(long_session, "Memory image hash recorded. Next, we need to preserve file system artifacts.")
    add_assistant(long_session, "Quarantine decision made. Host research-analyst-laptop-04 isolated from network. Legal hold initiated: L2027-44 per compliance team.")
    add_user(long_session, "Check process tree for command line arguments from the critical period.")
    add_assistant(long_session, "Process tree analyzed. Parent-child relationships suggest remote execution. C2 beacon communication pattern detected on port 443 to multiple destinations.")
    add_user(long_session, "Those destinations need to be blocked immediately and added to firewall deny-list.")
    add_assistant(long_session, "Blocking initiated. Destinations added: [REDACTED_IPV4_ADDRESS_11], [REDACTED_IPV4_ADDRESS_12]. Evidence collected and stored under case L2027-44 per legal hold.")

    print(f"Session before summarize: {len(long_session['messages'])} messages\n")
    print("Calling summarize_session(session, keep_recent=2)...\n")
    summarize_session(long_session, keep_recent=2)

    print("SUMMARY:")
    print(long_session["summary"])
    print(f"\nSession after summarize: {len(long_session['messages'])} messages (kept last {len(long_session['messages'])})")
    print("Recent messages still available for follow-up analysis.")
