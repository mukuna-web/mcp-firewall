FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir .

COPY policies ./policies
COPY fixtures ./fixtures
COPY workspace ./workspace
ENTRYPOINT ["mcp-firewall"]
CMD ["scan", "--policy", "policies/demo.toml", "--input", "fixtures/demo-requests.jsonl", "--output", "/output"]

