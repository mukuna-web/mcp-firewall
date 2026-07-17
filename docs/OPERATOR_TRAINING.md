# Operator training guide

1. Validate the policy before use and understand default deny.
2. Inspect the decision action, matched rule, reasons, and redacted evidence.
3. Never convert `approval` into `allow` automatically. Verify business purpose, arguments, destination, and least privilege through an external approval system with a named reviewer.
4. Treat malformed, unknown, oversized, secret-bearing, or injection-like calls as unresolved/denied evidence—not as safe calls.
5. Escalate policy ambiguity; do not weaken a rule to make a demo pass.

Calibrate reviewers on synthetic allow, approval, and deny cases. Stop forwarding if audit verification fails, evidence is insufficient, or upstream isolation is unavailable.
