"""Tests for repo-only static discovery — no network, no credentials."""

from pathlib import Path

from roast_my_logs.discovery import discover_service
from roast_my_logs.models import ServiceArchetype


def _write(root: Path, rel_path: str, content: str) -> None:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_detects_python_and_logging_module(tmp_path: Path):
    _write(tmp_path, "pyproject.toml", "[project]\nname='x'\n")
    _write(
        tmp_path,
        "app.py",
        "import logging\nlog = logging.getLogger(__name__)\n\ndef handler():\n    log.info('handled request')\n",
    )
    result = discover_service(tmp_path)
    assert result.language == "python"
    assert result.logging_framework == "logging"
    assert len(result.log_statements) == 1
    assert result.log_statements[0].current_level == "info"


def test_detects_java_slf4j_and_http_archetype(tmp_path: Path):
    _write(tmp_path, "pom.xml", "<project></project>")
    _write(
        tmp_path,
        "src/main/java/Handler.java",
        (
            "import org.slf4j.Logger;\n"
            "@RestController\n"
            "class Handler {\n"
            "  @GetMapping(\"/x\")\n"
            "  public String get() {\n"
            "    log.info(\"entering get\");\n"
            "    return \"ok\";\n"
            "  }\n"
            "}\n"
        ),
    )
    result = discover_service(tmp_path)
    assert result.language == "java"
    assert result.logging_framework == "slf4j"
    assert result.archetype == ServiceArchetype.REQUEST_RESPONSE
    assert len(result.log_statements) == 1


def test_detects_event_driven_archetype_from_kafka_listener(tmp_path: Path):
    _write(tmp_path, "pom.xml", "<project></project>")
    _write(
        tmp_path,
        "src/main/java/Consumer.java",
        "@KafkaListener(topics=\"orders\")\npublic void onMessage(String m) {}\n",
    )
    result = discover_service(tmp_path)
    assert result.archetype == ServiceArchetype.EVENT_DRIVEN


def test_detects_tracing_coverage(tmp_path: Path):
    _write(tmp_path, "pyproject.toml", "[project]\nname='x'\n")
    _write(tmp_path, "app.py", "import opentelemetry\nimport logging\nlog = logging.getLogger(__name__)\n")
    result = discover_service(tmp_path)
    assert result.has_tracing is True
    assert result.tracing_library == "opentelemetry"


def test_detects_duplicate_field_config_bug(tmp_path: Path):
    _write(
        tmp_path,
        "logback.xml",
        '<pattern>%X{requestId} %msg %X{requestId}%n</pattern>',
    )
    result = discover_service(tmp_path)
    assert result.duplicate_field_config_bug is True


def test_no_config_bug_when_field_not_repeated(tmp_path: Path):
    _write(tmp_path, "logback.xml", '<pattern>%X{requestId} %msg%n</pattern>')
    result = discover_service(tmp_path)
    assert result.duplicate_field_config_bug is False


def test_skips_vendor_and_git_dirs(tmp_path: Path):
    _write(tmp_path, "pyproject.toml", "[project]\nname='x'\n")
    _write(tmp_path, "node_modules/pkg/index.py", "log.info('should not be scanned')\n")
    _write(tmp_path, "app.py", "import logging\nlog = logging.getLogger(__name__)\nlog.info('real')\n")
    result = discover_service(tmp_path)
    assert len(result.log_statements) == 1
    assert result.log_statements[0].file_path == "app.py"


def test_empty_repo_returns_unknown_archetype_and_notes(tmp_path: Path):
    result = discover_service(tmp_path)
    assert result.language is None
    assert result.archetype == ServiceArchetype.UNKNOWN
    assert any("Could not determine language" in n for n in result.notes)
