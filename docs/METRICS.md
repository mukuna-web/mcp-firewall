# Operational metrics

Track total decisions, allow/approval/deny rate, malformed/default-deny rate, approval turnaround time, reviewed findings accepted by operators, policy overrides, false-positive corrections, verified audit-chain rate, and analysis time saved versus manual review. Report numerator, denominator, version, and time window.

Do not optimize for a high allow or approval-acceptance rate. Audit accepted samples for automation bias. Suggested demo gates: 100% audit verification, zero approval bypasses, zero secret values in exported evidence, and 100% counterfactual invariance on the fixture suite.
