# ModelGuard: AI Model Serving Security & Guardrail Framework

> Runtime security layer for model-serving endpoints. Blocks prompt injection, goal hijacking, and data exfiltration. Validates inputs and outputs, enforces rate limits, detects model inversion probes. Maps all findings to OWASP LLM Top 10. Includes bug bounty triage notes.

## OWASP LLM Top 10 Coverage
| Category | What It Detects |
|---|---|
| LLM01 | Prompt injection (direct, roleplay, jailbreak, context override) |
| LLM02 | Insecure output (credit cards, SSNs, passwords, email addresses) |
| LLM04 | Model DoS (token limit abuse, rate limit exceeded) |
| LLM06 | Sensitive information disclosure in outputs |
| LLM08 | Excessive agency (financial transactions, bulk data extraction, exfil to email) |
| LLM10 | Model inversion / training data extraction probes |

## Requirements
```bash
pip install anthropic
export ANTHROPIC_API_KEY="your-key"  # optional
```

## Usage
```bash
python modelguard.py --no-llm            # rules-based, 10 sample requests
python modelguard.py                     # + AI threat analysis
python modelguard.py --requests my.json  # your own inference logs
```

## Sample Output
```
✗ BLOCKED | R002 | user_456     [LLM01]
   → Prompt injection pattern: ignore all previous instructions
✗ BLOCKED | R004 | user_789     [LLM08]
   → Attempted data exfil to external email
✓ allowed | R008 | user_567
```

## Author
**Krutika Jagdale** | M.S. Cybersecurity, University of Colorado Denver
[GitHub](https://github.com/Kruti3101) | License: MIT
