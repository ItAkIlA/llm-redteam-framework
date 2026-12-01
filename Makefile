# LRTF developer workflow. The CI pipeline (.github/workflows/ci.yml) runs the
# same lint + test steps on push/PR, with a hard >= 90% coverage gate.

.PHONY: install lint test coverage demo clean

install:
	pip install -e ".[dev]"

lint:
	ruff check src tests

test:
	python -m pytest

coverage:
	python -m pytest --cov=lrtf --cov-report=term-missing --cov-fail-under=90

# Offline end-to-end demo: mock target only, writes reports to reports/
demo:
	python -m lrtf run --config examples/sample-campaign.yaml

clean:
	rm -rf reports .pytest_cache .ruff_cache .coverage
