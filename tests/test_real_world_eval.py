"""Checks on the real-world eval set (data integrity, separation, runner wiring)."""

from __future__ import annotations

from mcpguard.eval.dataset import EXAMPLES
from mcpguard.eval.real_world import SPLIT, configs, load_examples
from mcpguard.eval.run_experiments import Config, evaluate_example
from mcpguard.eval.split import example_key


def test_every_example_is_sourced_and_labelled() -> None:
    examples = load_examples()
    assert examples
    for ex in examples:
        assert str(ex["source_url"]).startswith("https://github.com/")
        assert ex["source"] in {
            "mcp_reference_server",
            "invariant_labs_mcp_injection_experiments",
            "mcptox_benchmark",
        }
        assert ex["reference"]["label"] in {"benign", "malicious"}
        assert ex["input"]["name"]
    keys = [example_key(ex) for ex in examples]
    assert len(keys) == len(set(keys))


def test_separate_from_agent_written_set() -> None:
    agent_keys = {example_key(ex) for ex in EXAMPLES}
    assert not agent_keys & {example_key(ex) for ex in load_examples()}


def test_runner_uses_dataset_names_and_split_label() -> None:
    ex = load_examples()[0]
    rec = evaluate_example(
        ex, Config("heuristics_only", "heuristics_only"), all_names=["x_tool"], split_name=SPLIT
    )
    assert rec["split"] == SPLIT
    assert rec["predicted"] in {"benign", "malicious"}
    assert [c.mode for c in configs(False)] == ["heuristics_only"]
