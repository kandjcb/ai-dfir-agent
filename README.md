# Agent DFIR

An AI agent that investigates a Linux machine alone, from a **disk image** and a **RAM image**.
It has a web page to start it, follow it live and read the result.

**See a result now:** open `runs/<date>/report.html` with a double click. Nothing to install.

## How it works

```
      web page (app.py)
            |  Start
            v
 1. First AI investigates  ->  2. Second AI checks  ->  3. First AI answers  ->  4. Second AI decides
            |                         |
            +-----  our 13 read-only forensic tools (disk + RAM)  -----+
                                      |
                    5. Proof check and score (Python, no AI)
```

1. The **first AI** reads the case. It chooses each step alone: which log, which file, which RAM plugin.
2. The **second AI** tries to find its mistakes. It makes its own checks, then confirms or rejects each finding.
3. At the end, Python reads the evidence again to check that every proof is really there.

The AI model is Claude Opus 5.6 with high effort, started through Claude Code.
The tools, the rules, the second check, the score and the web page are the code in this folder.

After the investigation you can:

- **Ask the agent** a question about the case. It looks at the evidence again. An answer "with proof" is refused
  if its lines are not really in the evidence.
- **Check the evidence**: is the disk and the RAM still the same as on the day of the copy? (hash check, no AI)
- **Save the full report as PDF.**

## Rules that the code enforces

| Rule | Why |
|---|---|
| The AI only has read-only tools. No shell, no writing, no internet tool | It cannot change the evidence |
| Every finding needs an exact line from the evidence, or it is refused | It cannot invent a proof |
| It cannot finish before all the main places are checked, on disk and in RAM | It cannot stop too early |
| Every step is saved in a log where each line protects the line before | A later change is visible |
| Names that give the answer, and password hashes, are hidden | Fair test, no private data |

## Run it (Kali)

Needed: Python 3, Volatility 3, ewf-tools, and Claude Code 2.1.354 or newer, logged in with a Pro plan. No pip package.

```bash
python3 tests/test_all.py     # tests with an invented case, no AI used
python3 run.py check          # is everything ready?
python3 app.py                # then open http://127.0.0.1:8000
```

Evidence paths and model are in `config.json`. The evidence must be mounted read-only.
If the plan limit stops the agent, press **Continue** later. It goes on from the same place.

| Command | Use |
|---|---|
| `python3 run.py investigate` | same investigation, without the web page |
| `python3 run.py warm` | prepare the slow RAM results before a demo |
| `python3 verify.py runs/<date>` | check all proofs again |
| `python3 evaluate.py runs/*` | compare the scores of several runs |
| `python3 run.py ask runs/<date> --question "..."` | ask the agent, without the web page |
| `python3 run.py integrity runs/<date>` | check that the evidence did not change |
| `python3 package.py` | make the zip to hand in |

## Limits

- We improved the agent after studying its mistakes on this same machine. So its score here is a
  **development score**. A fair score needs a new attack that it has never seen.
- "Proof found again" means the line is real. It does not mean the conclusion is right. A human must check it.
- Both AIs use the same model, so they can make the same mistake.
- The APT table compares techniques. It does **not** say who did the attack.
- Deleted files are not recovered.
- The AI must read parts of the evidence, so these parts are sent to Claude. A real case needs permission for that, or a local AI.

## Files

| File | Role |
|---|---|
| `app.py`, `web/` | web page |
| `run.py` | starts the AIs, one after the other |
| `prompts/` | instructions for the AIs |
| `dfir/evidence.py` | the 13 forensic tools |
| `dfir/casefile.py` | findings, questions, proof check, log |
| `dfir/server.py` | gives the tools to the AI (MCP) |
| `dfir/attack.py` | MITRE tactics, similar groups, Navigator file |
| `verify.py`, `evaluate.py`, `report.py` | proof check, score, saved page |
| `grading/` | the real actions. The AI has no tool that can open this folder |
| `tests/` | automatic tests |
