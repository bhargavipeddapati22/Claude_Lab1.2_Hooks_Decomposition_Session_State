# Claude Lab 1.2 – Hooks, Task Decomposition & Session State

This project demonstrates three important concepts from the Claude Agentic Systems curriculum:

- **S5 – Hooks & Interception**
- **S6 – Task Decomposition Strategies**
- **S7 – Session Management & State Handling**

The lab contains working Python examples that implement deterministic safety hooks, adaptive task decomposition, and persistent conversation sessions.

---

# Project Structure

```
Claude_Lab1.2_Hooks_Decomposition_Session_State/
│
├── agent_with_hooks.py        # Agent using tool hooks
├── tool_hooks.py              # Hook implementations
├── decompose.py               # Adaptive task decomposition
├── session_manager.py         # Session persistence
├── image.png                  # Lab screenshot/reference
├── README_Lab2_Exercises.md   # Original lab instructions
└── README.md                  # Project documentation
```

---

# Features

## 1. Hooks & Interception (S5)

The project demonstrates how deterministic hooks can validate or block tool execution before a tool performs any real action.

Implemented hooks include:

- Logging Hook
- Argument Validation Hook
- Protected Asset Hook

Protected assets include:

- Critical production servers
- Executive laptops
- Sensitive infrastructure IP addresses

Example protections:

- Prevent quarantining protected hosts
- Prevent blocking protected IPs
- Validate required tool arguments
- Record every tool invocation in an audit log

---

## 2. Task Decomposition (S6)

The project classifies cybersecurity incidents and routes them to specialized workflows.

Supported incident categories include:

- Phishing
- Malware
- Lateral Movement
- Data Exfiltration

Each category contains specialized instructions for:

- Investigation
- Containment
- Evidence collection
- Escalation

This demonstrates adaptive decomposition where the coordinator selects an appropriate specialist workflow.

---

## 3. Session Management (S7)

The project implements persistent session handling including:

- New session creation
- Save sessions to disk
- Resume previous sessions
- Fork existing sessions
- Conversation summarization

Sessions are stored as JSON files inside a `sessions/` directory.

---

# Prerequisites

- Python 3.10+
- Anthropic API Key

Install dependencies:

```bash
pip install httpx
```

Set the API key:

### Windows (PowerShell)

```powershell
$env:ANTHROPIC_API_KEY="your_api_key"
```

### Linux/macOS

```bash
export ANTHROPIC_API_KEY="your_api_key"
```

---

# Running the Project

## Run Hooks Demo

```bash
python agent_with_hooks.py
```

This demonstrates:

- Tool execution
- Hook validation
- Protected asset checks
- Audit logging

---

## Run Task Decomposition

```bash
python decompose.py
```

This classifies an incident and delegates it to the appropriate specialist workflow.

---

## Run Session Manager

```bash
python session_manager.py
```

Demonstrates:

- Creating sessions
- Saving sessions
- Resuming sessions
- Forking sessions
- Summarizing conversations

---

# Hook Execution Flow

```
User Request
      │
      ▼
Claude Chooses Tool
      │
      ▼
Logging Hook
      │
      ▼
Argument Validation Hook
      │
      ▼
Protected Asset Hook
      │
      ▼
Allowed?
 ┌─────────────┐
 │ Yes         │
 │             │
 ▼             ▼
Run Tool    Block Tool
      │
      ▼
Audit Log
```

---

# Key Learning Outcomes

### S5 – Hooks & Interception

- Deterministic safety checks
- Programmatic enforcement
- Input validation
- Protected resource blocking
- Audit logging

---

### S6 – Task Decomposition

- Coordinator pattern
- Specialist routing
- Adaptive branching
- Domain-specific workflows

---

### S7 – Session State

- Conversation persistence
- Session resumption
- Session forking
- Context summarization

---

# Files Overview

| File | Purpose |
|------|---------|
| `agent_with_hooks.py` | Runs the agent with hook validation |
| `tool_hooks.py` | Implements logging, validation, and protection hooks |
| `decompose.py` | Demonstrates adaptive task decomposition |
| `session_manager.py` | Handles persistent session state |
| `README_Lab2_Exercises.md` | Original lab instructions |

---

# Example Workflow

1. User submits a security request.
2. Claude selects an appropriate tool.
3. Hooks validate the request.
4. Protected assets are checked.
5. Valid requests execute.
6. Invalid requests are blocked.
7. Every action is logged.
8. Sessions can be saved and resumed for future interactions.

---

# Concepts Demonstrated

- Agentic Loop
- Tool Use
- Programmatic Guardrails
- Hooks & Interception
- Adaptive Task Decomposition
- Session Persistence
- Context Management
- Audit Logging
- Deterministic Validation

---

# Author

Prepared as part of the **Claude Certification – Lab 1.2** covering:

- S5 – Hooks & Interception
- S6 – Task Decomposition
- S7 – Session Management & State Handling