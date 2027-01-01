# Incident ticket

- Host: `elafi`, Ubuntu 24.04 workstation
- Reported: strange activity on the evening of 2026-11-25. The exact time is not known
- Evidence: disk (mounted read-only) and one RAM image taken at 19:26:46 UTC
- The analyst used `avml` to take the RAM image. That is the acquisition, not the attacker.
- Questions: What happened? In what order? Is there persistence? Is the attacker still active?
  Can we trust the evidence?
- Note on the mount: the read-only view shows one fake owner and readable permissions for all
  files. Do not draw conclusions from file owner or read permissions. Times, sizes and setuid bits are real.
