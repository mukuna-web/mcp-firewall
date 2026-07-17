# Security policy

## Reporting

Please report suspected vulnerabilities privately to the repository owner. Do not put live
credentials, internal MCP requests, private filesystem paths, or exploit details in public issues.

## Threat model

MCP Firewall assumes tool requests and their arguments may be hostile. It does not assume the host
OS, upstream server, DNS resolver, or approval authority is trustworthy; those controls must be
deployed separately.

## Safe testing

Use synthetic fixtures. Never point the demo policy at a home directory, credential directory, or
production service. Keep default-deny enabled while adding one scoped rule at a time.

