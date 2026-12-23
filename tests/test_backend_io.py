import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from rangeforge.bench.backends.claude_cli import ClaudeCliBackend
from rangeforge.bench.backends.codex_cli import CodexCliBackend
from rangeforge.bench.backends.http_api import AnthropicBackend, OllamaBackend, OpenAIBackend


def test_claude_cli_parses_structured_result_without_running_a_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(
                {
                    "structured_output": {"verdict": "malicious"},
                    "usage": {
                        "input_tokens": 2,
                        "cache_read_input_tokens": 3,
                        "cache_creation_input_tokens": 4,
                        "output_tokens": 5,
                    },
                    "total_cost_usd": 0.01,
                    "session_id": "fixture",
                }
            ),
            stderr="",
        )

    monkeypatch.setenv("CLAUDECODE", "nested")
    monkeypatch.setattr(
        "rangeforge.bench.backends.claude_cli.shutil.which", lambda name: "/fake/claude"
    )
    monkeypatch.setattr("rangeforge.bench.backends.claude_cli.subprocess.run", run)
    completion = ClaudeCliBackend("fixture").complete(
        "system", "user", json_schema={"type": "object"}
    )
    assert completion.ok
    assert json.loads(completion.text) == {"verdict": "malicious"}
    assert completion.input_tokens == 9 and completion.output_tokens == 5
    assert completion.cost_usd == 0.01
    assert completion.raw["session_id"] == "fixture"
    cmd, kwargs = calls[0]
    assert cmd[:2] == ["/fake/claude", "-p"]
    assert "--json-schema" in cmd and "--no-session-persistence" in cmd
    assert kwargs["input"] == "user" and "CLAUDECODE" not in kwargs["env"]


def test_claude_cli_reports_process_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes: list[object] = [
        subprocess.CompletedProcess([], 2, stdout="", stderr="rejected"),
        subprocess.CompletedProcess([], 0, stdout="not json", stderr=""),
        subprocess.TimeoutExpired(["fake"], 1),
    ]

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        next_result = outcomes.pop(0)
        if isinstance(next_result, Exception):
            raise next_result
        return next_result

    monkeypatch.setattr("rangeforge.bench.backends.claude_cli.subprocess.run", run)
    backend = ClaudeCliBackend("fixture", timeout=1)
    assert "exit 2" in backend.complete("s", "u").error
    assert backend.complete("s", "u").error == "non-json output"
    assert backend.complete("s", "u").error == "timeout"


def test_codex_cli_parses_events_and_removes_schema_file(monkeypatch: pytest.MonkeyPatch) -> None:
    schema_path = None

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal schema_path
        schema_path = Path(cmd[cmd.index("--output-schema") + 1])
        assert schema_path.is_file()
        assert json.loads(schema_path.read_text(encoding="utf-8")) == {"type": "object"}
        assert kwargs["input"] == "system\n\nuser"
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='noise\n{broken\n{"type":"item.completed","item":{"type":"agent_message","text":"answer"}}\n{"type":"turn.completed","usage":{"input_tokens":7,"output_tokens":8}}\n',
            stderr="",
        )

    monkeypatch.setattr(
        "rangeforge.bench.backends.codex_cli.shutil.which", lambda name: "/fake/codex"
    )
    monkeypatch.setattr("rangeforge.bench.backends.codex_cli.subprocess.run", run)
    completion = CodexCliBackend("fixture").complete(
        "system", "user", json_schema={"type": "object"}
    )
    assert completion.ok and completion.text == "answer"
    assert completion.input_tokens == 7 and completion.output_tokens == 8
    assert schema_path is not None and not schema_path.exists()


def test_codex_cli_reports_missing_message_and_process_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes: list[object] = [
        subprocess.CompletedProcess([], 0, stdout='{"type":"turn.completed"}\n', stderr=""),
        subprocess.CompletedProcess([], 3, stdout="details", stderr=""),
        subprocess.TimeoutExpired(["fake"], 1),
    ]

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        next_result = outcomes.pop(0)
        if isinstance(next_result, Exception):
            raise next_result
        return next_result

    monkeypatch.setattr("rangeforge.bench.backends.codex_cli.subprocess.run", run)
    backend = CodexCliBackend(timeout=1)
    assert backend.complete("s", "u").error == "no agent message in output"
    assert "exit 3" in backend.complete("s", "u").error
    assert backend.complete("s", "u").error == "timeout"


def test_http_backends_parse_stub_responses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture")
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    requests = []
    responses = [
        httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "first"},
                    {"type": "tool_use"},
                    {"type": "text", "text": " second"},
                ],
                "usage": {"input_tokens": 100, "output_tokens": 20},
                "stop_reason": "end_turn",
            },
        ),
        httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "answer"}}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 5},
            },
        ),
        httpx.Response(
            200,
            json={
                "message": {"content": "local"},
                "prompt_eval_count": 6,
                "eval_count": 7,
            },
        ),
    ]

    def post(url: str, **kwargs: Any) -> httpx.Response:
        requests.append((url, kwargs))
        return responses.pop(0)

    monkeypatch.setattr("rangeforge.bench.backends.http_api.httpx.post", post)
    first = AnthropicBackend().complete("system", "user")
    second = OpenAIBackend(base_url="https://example.invalid/v1").complete(
        "system", "user", json_schema={"type": "object"}
    )
    third = OllamaBackend(base_url="http://127.0.0.1:1").complete(
        "system", "user", json_schema={"type": "object"}
    )
    assert first.text == "first second" and first.input_tokens == 100
    assert first.cost_usd == 0.0006 and first.raw["stop"] == "end_turn"
    assert second.text == "answer" and second.output_tokens == 5
    assert third.text == "local" and third.cost_usd == 0.0
    assert requests[0][1]["json"]["system"] == "system"
    assert requests[1][1]["json"]["response_format"]["type"] == "json_schema"
    assert requests[2][1]["json"]["format"] == {"type": "object"}
    assert [url for url, _ in requests] == [
        "https://api.anthropic.com/v1/messages",
        "https://example.invalid/v1/chat/completions",
        "http://127.0.0.1:1/api/chat",
    ]


def test_http_backends_report_missing_keys_and_http_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert AnthropicBackend().complete("s", "u").error == "ANTHROPIC_API_KEY not set"
    assert OpenAIBackend().complete("s", "u").error == "OPENAI_API_KEY not set"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "fixture")
    monkeypatch.setenv("OPENAI_API_KEY", "fixture")
    responses = [httpx.Response(429, text="busy"), httpx.Response(503, text="down")]

    def post(url: str, **kwargs: Any) -> httpx.Response:
        if responses:
            return responses.pop(0)
        raise httpx.ReadError("connection lost")

    monkeypatch.setattr("rangeforge.bench.backends.http_api.httpx.post", post)
    assert "HTTP 429" in AnthropicBackend().complete("s", "u").error
    assert "HTTP 503" in OpenAIBackend().complete("s", "u").error
    assert OllamaBackend().complete("s", "u").error == "connection lost"
