# Privacy and local analysis

MCP Firewall runs locally and needs no API key or remote service. Audit and report generation redact secret-like values before persistence. CSV is allowlisted to request ID, tool, action, rule, and reasons; it excludes raw arguments and sanitized request bodies.

Redaction is defense in depth, not a guarantee that arbitrary content contains no personal data. Use synthetic fixtures for demos, restrict output permissions, define retention, and delete JSONL/JSON/CSV/HTML/PDF artifacts together. A hosted collector or centralized audit store creates a new data boundary and needs access control, encryption, deletion, and incident procedures.
