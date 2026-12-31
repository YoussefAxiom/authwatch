.PHONY: install sample test analyze

install:
	pip install -e ".[dev]"

sample:
	python scripts/generate_log.py

test:
	pytest

analyze:
	authwatch analyze data/sample/auth.log --year 2026 --json reports/findings.json
