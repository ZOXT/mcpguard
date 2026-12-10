.PHONY: install lint format type test seed eval eval-heuristics

install:
	uv sync --extra dev

lint:
	uv run ruff check .

format:
	uv run ruff format .

type:
	uv run mypy src

test:
	uv run pytest

seed:
	uv run python -m mcpguard.eval.seed_dataset

eval:
	uv run python -m mcpguard.eval.run_experiments --llm --langsmith

eval-heuristics:
	uv run python -m mcpguard.eval.run_experiments
