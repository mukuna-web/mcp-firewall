.PHONY: install test lint typecheck verify demo build

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest

lint:
	ruff check src tests
	ruff check --select S src

typecheck:
	mypy src/mcp_firewall

verify: lint typecheck
	python -m pytest --cov=mcp_firewall --cov-branch --cov-report=term-missing

demo:
	python -m mcp_firewall scan --policy policies/demo.toml --input fixtures/demo-requests.jsonl --output demo

build:
	python -m build

