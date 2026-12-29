"""Regression checks for application log boundaries. No external services required."""

import asyncio
import logging
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def engine(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "ai-engine"))
    import app

    return app


def sample_alert():
    return {
        "alert_id": "team:7.1-A",
        "source": "local",
        "rule_description": "Routine status",
        "raw_log": "fixture",
        "severity": 1,
        "timestamp": "2026-01-01",
    }


@pytest.mark.parametrize("field", ["alert_id", "source"])
@pytest.mark.parametrize("separator", ["\r", "\n", "\u2028", "\x1b"])
def test_invalid_log_identifiers_rejected(engine, field, separator, monkeypatch):
    analyze = AsyncMock()
    monkeypatch.setattr(engine.analyzer, "analyze", analyze)
    payload = sample_alert()
    payload[field] += separator + "extra"
    assert TestClient(engine.app).post("/analyze", json=payload).status_code == 422
    analyze.assert_not_called()


def test_analysis_error_keeps_context_without_exception_body(engine, monkeypatch, caplog):
    error = ValueError("private detail\r\nextra")
    monkeypatch.setattr(engine.analyzer, "triage_chain", Mock(run=Mock(side_effect=error)))
    monkeypatch.setattr(engine.analyzer, "_stats", {"errors": 0})
    response = TestClient(engine.app).post("/analyze", json=sample_alert())
    assert response.status_code == 500
    assert engine.analyzer._stats["errors"] == 1
    assert "team:7.1-A" in caplog.text and "ValueError" in caplog.text
    assert "private detail" not in caplog.text
    assert "private detail" not in response.text


def test_invalid_model_output_does_not_reach_logs(engine, caplog):
    result = engine.analyzer._parse_triage_json('{"verdict":"private detail"}')
    assert result["verdict"] == "ENRICH"
    assert "Invalid LLM triage contract" in caplog.text
    assert "private detail" not in caplog.text


def test_case_logging_preserves_response_and_limits_identifiers(engine, monkeypatch, caplog):
    import httpx

    case = {"_id": "A\r\nB\u2028C\x1b" + "z" * 200}
    post = AsyncMock(return_value=Mock(json=Mock(return_value=case)))
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    caplog.set_level(logging.INFO, logger="thehive_client")
    alert = dict(sample_alert(), alert_id="a\nb")
    result = asyncio.run(engine.hive_client.create_case(alert, {}))
    assert result == case
    assert post.await_args.kwargs["json"]["description"].find("a\nb") >= 0
    assert caplog.messages == ["TheHive case created: A__B_C_" + "z" * 121 + " for alert a_b"]


def test_case_failure_omits_remote_error_body(engine, monkeypatch, caplog):
    import httpx

    post = AsyncMock(side_effect=RuntimeError("private detail\nextra"))
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    assert asyncio.run(engine.hive_client.create_case(sample_alert(), {})) is None
    assert "RuntimeError" in caplog.text
    assert "private detail" not in caplog.text
