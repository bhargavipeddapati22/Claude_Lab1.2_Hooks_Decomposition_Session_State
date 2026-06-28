import ipaddress


PROTECTED_HOSTS = [
    "trading-prod-01",
    "trading-prod-02",
    "trading-prod-03",
    "market-data-relay-01",
    "market-data-relay-02",
    "exec-laptop-ceo",
    "exec-laptop-cfo",
    "exec-laptop-ciso",
]

PROTECTED_IPS = [
    "[REDACTED_IPV4_ADDRESS_1]",  # Reuters market-data
    "[REDACTED_IPV4_ADDRESS_2]",  # Bloomberg terminal
    "[REDACTED_IPV4_ADDRESS_3]",  # prime-broker API
    "[REDACTED_IPV4_ADDRESS_4]",  # clearing-house webhook
]


def logging_hook(tool_name, tool_input):
    print(f"Tool: {tool_name}")
    print(f"Input keys: {list(tool_input.keys())}")
    return (True, "")


def arg_validation_hook(tool_name, tool_input):
    if tool_name == "block_ip":
        if "ip" not in tool_input:
            return (False, "missing or invalid IP address")
        try:
            ipaddress.IPv4Address(tool_input["ip"])
        except (ValueError, ipaddress.AddressValueError):
            return (False, "missing or invalid IP address")
        return (True, "")

    elif tool_name == "quarantine_host":
        if "hostname" not in tool_input:
            return (False, "missing hostname")
        return (True, "")

    elif tool_name == "disable_user":
        if "username" not in tool_input:
            return (False, "missing username")
        return (True, "")

    return (True, "")


def protected_asset_hook(tool_name, tool_input):
    if tool_name == "quarantine_host":
        hostname = tool_input.get("hostname")
        if hostname in PROTECTED_HOSTS:
            return (False, f"policy: {hostname} is a protected trading host")
        return (True, "")

    elif tool_name == "block_ip":
        ip = tool_input.get("ip")
        if ip in PROTECTED_IPS:
            return (False, f"policy: {ip} is a protected infrastructure IP")
        return (True, "")

    elif tool_name == "disable_user":
        username = tool_input.get("username")
        if username in ["ceo", "cfo", "ciso"]:
            return (False, f"policy: {username} is a protected executive account")
        if username and username.endswith("@northgate-exec"):
            return (False, f"policy: {username} is a protected executive account")
        return (True, "")

    return (True, "")


def run_tool(tool_name, tool_input, tool_fn, hooks, audit_log):
    for hook in hooks:
        allowed, reason = hook(tool_name, tool_input)
        if not allowed:
            audit_log.append({
                "tool_name": tool_name,
                "tool_input": tool_input,
                "status": "BLOCKED",
                "reason": reason,
            })
            print(f"BLOCKED: {tool_name} - {reason}")
            return f"BLOCKED by policy: {reason}"

    audit_log.append({
        "tool_name": tool_name,
        "tool_input": tool_input,
        "status": "allowed",
    })
    return tool_fn(tool_input)


def print_audit_log(audit_log):
    for i, entry in enumerate(audit_log, 1):
        tool_name = entry.get("tool_name")
        status = entry.get("status")
        reason = entry.get("reason", "")
        if reason:
            print(f"{i}. {tool_name} - {status} - {reason}")
        else:
            print(f"{i}. {tool_name} - {status}")


def _block_ip(tool_input):
    ip = tool_input.get("ip")
    return f"[Firewall] IP {ip} added to deny-list (simulated)"


def _quarantine_host(tool_input):
    hostname = tool_input.get("hostname")
    return f"[EDR] Host {hostname} isolated from network (simulated)"


def _disable_user(tool_input):
    username = tool_input.get("username")
    return f"[IAM] User {username} account disabled (simulated)"


def _query_siem(tool_input):
    query = tool_input.get("query", "")
    return f"[SIEM] Query executed: {query} - returned 0 results (simulated)"


DEMO_TOOLS = {
    "block_ip": _block_ip,
    "quarantine_host": _quarantine_host,
    "disable_user": _disable_user,
    "query_siem": _query_siem,
}


if __name__ == "__main__":
    hooks = [logging_hook, arg_validation_hook, protected_asset_hook]
    audit_log = []

    # Test 1: quarantine_host on "research-analyst-laptop-04" (should be ALLOWED)
    result = run_tool("quarantine_host", {"hostname": "research-analyst-laptop-04"}, DEMO_TOOLS["quarantine_host"], hooks, audit_log)
    print(f"Result: {result}\n")

    # Test 2: quarantine_host on "trading-prod-01" (should be BLOCKED by policy)
    result = run_tool("quarantine_host", {"hostname": "trading-prod-01"}, DEMO_TOOLS["quarantine_host"], hooks, audit_log)
    print(f"Result: {result}\n")

    # Test 3: block_ip with no 'ip' key at all (should be BLOCKED by validation)
    result = run_tool("block_ip", {}, DEMO_TOOLS["block_ip"], hooks, audit_log)
    print(f"Result: {result}\n")

    # Test 4: disable_user with username "ceo" (should be BLOCKED by exec-account policy)
    result = run_tool("disable_user", {"username": "ceo"}, DEMO_TOOLS["disable_user"], hooks, audit_log)
    print(f"Result: {result}\n")

    print("=== AUDIT LOG ===")
    print_audit_log(audit_log)
