# Contributing

1. Create a Python 3.11+ virtual environment.
2. Install `pip install -e ".[dev]"`.
3. Add a failing security or behavior test before implementation.
4. Run `make verify` and `make build`.
5. Use synthetic request fixtures with no real credentials or private data.

Every new allow rule or detector bypass must include a negative test that proves the intended
boundary remains enforced.

