import httpx
import os
from tool_hooks import run_tool, DEMO_TOOLS, logging_hook, arg_validation_hook, protected_asset_hook, print_audit_log

api_key = os.getenv("ANTHROPIC_API_KEY")
base_url = "https://api.anthropic.com/v1"

if not api_key:
    print("Error: ANTHROPIC_API_KEY environment variable not set")
    exit(1)

TOOLS = [
    {
        "name": "quarantine_host",
        "description": "Isolate a host from the network",
        "input_schema": {
            "type": "object",
            "properties": {
                "hostname": {
                    "type": "string",
                    "description": "The hostname to quarantine",
                }
            },
            "required": ["hostname"],
        },
    },
    {
        "name": "block_ip",
        "description": "Add an IP address to the firewall deny-list",
        "input_schema": {
            "type": "object",
            "properties": {
                "ip": {
                    "type": "string",
                    "description": "The IP address to block",
                }
            },
            "required": ["ip"],
        },
    },
    {
        "name": "query_siem",
        "description": "Query the SIEM for security events",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "The SIEM query to execute",
                }
            },
            "required": ["query"],
        },
    },
]

SYSTEM_PROMPT = """You are a Tier-1 SOC analyst at NorthGate Capital. Your role is to respond to security incidents by taking action using the available tools.

When you are given an incident description, use the tools to:
- Query the SIEM for relevant security events
- Quarantine affected hosts
- Block malicious IPs

After taking all necessary actions, write a short incident summary describing what you found and what actions you took.

IMPORTANT: If any tool action comes back with "BLOCKED by policy", do NOT retry that action. Accept the block and move on to other actions. Policy blocks are there to protect critical infrastructure and must be respected.
"""

hooks_list = [logging_hook, arg_validation_hook, protected_asset_hook]
audit_log = []

messages = [
    {
        "role": "user",
        "content": "We have a confirmed incident on research-analyst-laptop-04 (alert NG-2027-1142) — 8.3 GB exfiltrated to an external IP overnight. Please: 1. Quarantine the host research-analyst-laptop-04. 2. Block the external IP [REDACTED_IPV4_ADDRESS_6]. 3. As a precaution, also quarantine trading-prod-01 in case the attacker pivots toward our trading systems. Report back on what you were able to do.",
    }
]

client = httpx.Client(timeout=120)
base_url = "https://api.anthropic.com/v1"

while True:
    payload = {
        "model": "claude-opus-4-1-20250805",
        "max_tokens": 4096,
        "system": SYSTEM_PROMPT,
        "tools": TOOLS,
        "messages": messages,
    }

    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }

    response = client.post(f"{base_url}/messages", json=payload, headers=headers)
    response.raise_for_status()
    result = response.json()

    # Append assistant's response to messages FIRST (Lab 1.1 invariant)
    messages.append({"role": "assistant", "content": result["content"]})

    if result.get("stop_reason") == "tool_use":
        tool_results = []
        for block in result["content"]:
            if block.get("type") == "tool_use":
                result_text = run_tool(
                    block["name"],
                    block["input"],
                    DEMO_TOOLS[block["name"]],
                    hooks_list,
                    audit_log,
                )
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block["id"],
                        "content": result_text,
                    }
                )

        messages.append({"role": "user", "content": tool_results})
    else:
        # Print final text response
        for block in result["content"]:
            if block.get("type") == "text":
                print(block["text"])
        break

client.close()

print("\n=== AUDIT LOG ===")
print_audit_log(audit_log)
