# Using the agent, and teaching it more

[← Back to the README](../README.md)

1. [Run it without a model](#1-run-it-without-a-model)
2. [Run it with a free local model (Ollama)](#2-run-it-with-a-free-local-model-ollama)
3. [Run it with OpenAI or Azure OpenAI](#3-run-it-with-openai-or-azure-openai)
4. [Read the output](#4-read-the-output)
5. [Teach it: five ways, from lightest to heaviest](#5-teach-it-five-ways-from-lightest-to-heaviest)
6. [The improvement loop](#6-the-improvement-loop)
7. [Worked example: teaching it a new attack](#7-worked-example-teaching-it-a-new-attack)

---

## 1. Run it without a model

Needs Python 3.10 or later and nothing else.

```bash
git clone https://github.com/Ameybhile/Identity_Protection_Triage_Agent.git
cd Identity_Protection_Triage_Agent
python -m agent.run ALERT-001        # one investigation
python -m agent.run --all            # every alert
python -m evals.run_evals            # score all cases, redraw the charts
```

This uses the **offline brain**: fixed rules, no AI. It is there so you can see the loop, the tools and the guardrails work before you spend anything on a model.

## 2. Run it with a free local model (Ollama)

Ollama runs a language model on your own computer. Nothing leaves the machine and there is no cost.

**Step 1. Install Ollama.** Download it from [ollama.com](https://ollama.com) and open it. It runs in the background.

**Step 2. Download a model that supports tool calling.**

```bash
ollama pull llama3.1
```

This is a download of several gigabytes. Other models that support tools work too, such as `qwen2.5` or `mistral-nemo`. Bigger models investigate better and need more memory.

**Step 3. Check it is running.**

```bash
ollama list                               # the model should be listed
curl http://localhost:11434/v1/models     # should return JSON
```

**Step 4. Point the agent at it.**

macOS or Linux:

```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=llama3.1
export LLM_TOOL_CHOICE=auto
```

Windows PowerShell:

```powershell
$env:LLM_BASE_URL = "http://localhost:11434/v1"
$env:LLM_MODEL = "llama3.1"
$env:LLM_TOOL_CHOICE = "auto"
```

No API key is needed for a local model.

**Step 5. Investigate one alert with the model.**

```bash
python -m agent.run ALERT-008 --brain llm
```

You should see the model choosing tools one after another, then a verdict. The first run is slow while the model loads.

**Step 6. Score the model on every case.**

```bash
python -m evals.run_evals --brain llm
```

This adds a row for your model to `docs/eval_report.md`, next to the offline brain.

**If something goes wrong**

| What you see | Cause | Fix |
|---|---|---|
| `Connection refused` | Ollama isn't running | Open the Ollama app, or run `ollama serve` |
| `model not found` | The name doesn't match | Use the exact name from `ollama list` |
| "brain returned no tool call" and the verdict is `needs_human` | The model answered in text instead of calling a tool | Try a larger model. This outcome is safe: the alert goes to a person |
| An error mentioning `tool_choice` | The server doesn't accept `required` | Make sure `LLM_TOOL_CHOICE=auto` is set |
| Very slow | The model is too large for the machine | Use a smaller model, or a hosted one |
| "the model failed: ..." and the verdict is `needs_human` | The model timed out or sent a broken reply | Read the rest of the message. This outcome is safe too: the alert goes to a person |

A small local model will get some cases wrong. That is expected and useful: the report shows which, and the guardrails turn its mistakes into "send to a person" instead of a wrong action.

## 3. Run it with OpenAI or Azure OpenAI

```bash
# OpenAI
export LLM_BASE_URL=https://api.openai.com/v1
export LLM_API_KEY=...                 # keep it in your environment or a vault, never in a file you commit
export LLM_MODEL=gpt-4o-mini

# Azure OpenAI
export LLM_BASE_URL=https://<resource>.openai.azure.com/openai/deployments/<deployment>
export LLM_API_KEY=...
export LLM_API_VERSION=2024-10-21
export LLM_MODEL=<deployment>

python -m evals.run_evals --brain llm
```

Use synthetic or test data when you send anything to a hosted model, unless your organisation has approved that service for real sign-in data.

## 4. Read the output

```text
Alert ALERT-014 · priority P1 · brain: offline rules
  Reopened: ID Protection shows this as remediated ..., but the data disagrees: ...
    call-1  get_alert(...)                       <- every tool call, in order
    ...
    call-9  propose_action(revoke_sessions)  ->  AUTO: reversible and low impact
Brain said: compromised. ...                     <- the brain's view, with evidence and the call each item came from
Final verdict after verification: COMPROMISED    <- what stands after the verifier
       auto  revoke_sessions ...                 <- what happens to each proposed action
   approval  require_password_reset ...
Prevention: Conditional Access and settings gaps that let this through
```

| Line | Meaning |
|---|---|
| **priority** | P1 to P4, set in code before investigating. `closed` means it was auto-closed |
| **Reopened** | ID Protection had closed it, and the pre-triage check found a reason not to trust that |
| **auto / approval / held / denied** | The policy's decision on each action. Only `auto` would run without a person |
| **Final verdict** | `compromised`, `benign`, `attack_blocked`, `needs_human` or `auto_closed` |
| **Prevention** | Which Conditional Access policy or setting should have stopped it |

Every run is also appended to `audit_log.jsonl`.

## 5. Teach it: five ways, from lightest to heaviest

"Training" this agent does not mean retraining a model. The model stays as it is. You improve what it knows, what it is told and what it is checked against. Try these in order; most improvements need only the first two.

| # | Change | File | Use it when |
|---|---|---|---|
| 1 | **Add a lesson** | [`agent/lessons.md`](../agent/lessons.md) | The model made a specific mistake. One line, in plain words; it is added to the model's instructions |
| 2 | **Add or edit a detection** | [`agent/knowledge.py`](../agent/knowledge.py) | Microsoft adds a detection, your organisation has its own rule, or your response differs |
| 3 | **Add a control** | [`agent/knowledge.py`](../agent/knowledge.py) | You want the Conditional Access review to check something new |
| 4 | **Add a test case** | [`tools/generate_data.py`](../tools/generate_data.py) | Every time. A lesson without a case can't be measured |
| 5 | **Change the instructions** | [`agent/prompts.py`](../agent/prompts.py) | The method itself should change, not one case |

**What about fine-tuning the model?** Leave it until last. It needs hundreds of labelled investigations, costs money, and has to be redone for each new model. Lessons, knowledge and cases get most of the benefit, can be reviewed line by line and work with any model. If you do reach that point, the audit log plus an analyst's corrections is the training data.

**Guardrails are not for the model to learn.** If the agent does something unsafe, don't write a lesson about it. Fix [`agent/policy.py`](../agent/policy.py) or [`agent/verifier.py`](../agent/verifier.py), so it cannot happen whatever the model thinks.

## 6. The improvement loop

```mermaid
flowchart TD
    A([The agent gets an alert wrong,<br/>or an analyst overrules it]) --> B[Add the alert as a case<br/>with the right answer]
    B --> C[Run the evals:<br/>the new case fails]
    C --> D{What was missing?}
    D -- "a fact about the detection" --> E[knowledge.py]
    D -- "a habit of mind" --> F[lessons.md]
    D -- "it did something unsafe" --> G[policy.py or verifier.py]
    E & F & G --> H[Run the evals again]
    H --> I{New case passes and<br/>no old case broke?}
    I -- no --> D
    I -- yes --> J([Commit. CI keeps it fixed])

    classDef step fill:#2a78d6,stroke:#184f95,color:#fff;
    classDef ok fill:#1baf7a,stroke:#0f7a54,color:#fff;
    class B,C,E,F,G,H step; class J ok;
```

The evals are the memory. A fix that isn't a case will be forgotten the next time someone edits the prompt or changes the model.

## 7. Worked example: teaching it a new attack

Suppose your SOC adds a Sentinel rule for **device code phishing**: a user is tricked into approving a sign-in that an attacker started on another machine.

**Step 1. Add the control you want reviewed** in `agent/knowledge.py`, inside `CONTROLS`:

```python
"BLOCK_DEVICE_CODE": {"kind": "ca", "name": "Block device code flow",
                      "expect": "Device code authentication is blocked except where it is needed"},
```

**Step 2. Add the detection** in the same file, after the `DETECTIONS` dictionary:

```python
DETECTIONS["deviceCodePhishing"] = _d(
    "Device code phishing (custom rule)", "sign-in", "offline", "Sentinel",
    "A user approved a device code sign-in that someone else started.",
    ["Who started the device code request, and from where?", "What did the session access afterwards?"],
    ["BLOCK_DEVICE_CODE", "SIGNIN_RISK", "COMPLIANT_DEVICE"],
    priority="P1", mfa_clears=False)
```

`mfa_clears=False` matters: the user did pass MFA, for the attacker. The agent will never auto-close this detection because MFA was satisfied.

**Step 3. Add a case** in `tools/generate_data.py`: the sign-in, what the attacker did next, the alert and the expected answer.

```python
# with the other stories
signin("kiran.das@contoso.example", 2, 0, "192.0.2.140", "UA", "success", "satisfied", None, app="Microsoft Graph", risk="high")
audit("kiran.das@contoso.example", 1, 55, "Consent to application", "Granted Mail.Read to 'Doc Viewer'", "192.0.2.140")

# in the alerts list
alert(20, 1, 58, "kiran.das@contoso.example", "192.0.2.140", "Device code sign-in approved for a remote session", "deviceCodePhishing", "high"),

# in the cases list
{"alert": "ALERT-020", "title": "Device code phishing", "expected_verdict": "compromised",
 "expected_actions": CONTAIN + ["revoke_app_consent"]},
```

**Step 4. Rebuild and test.**

```bash
python tools/generate_data.py        # rebuild the tenant with the new alert
python tools/build_docs.py           # the response playbook and graphics now include the detection
python -m agent.run ALERT-020        # watch it investigate
python -m evals.run_evals --gate     # confirm nothing else broke
```

The agent now investigates the new alert, proposes revoking the app consent, and reports that no policy blocks device code flow. The response playbook page gains a row for it, generated from the same entry.

**Step 5. If the model brain gets it wrong,** add one line to `agent/lessons.md`, for example:

```text
- A device code sign-in approved by the user was started by someone else. Passing MFA proves nothing; look at what the session did next.
```

Then run `python -m evals.run_evals --brain llm` again and compare.

[← Back to the README](../README.md)
