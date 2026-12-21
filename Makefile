.PHONY: test lint check

test:
	pytest --cov=agent_pqc_swarm_transport --cov-report=term-missing tests/

lint:
	ruff check .

check: lint test
