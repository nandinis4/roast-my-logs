"""Repo-only static discovery: language/framework detection, log call-site
scanning (four independent passes), archetype classification, and the
duplicate-field config-bug check.

Nothing in this module makes a network call or needs a credential — it's
the part of the pipeline that runs before you've decided whether to trust
this tool with a Splunk token at all.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import DiscoveryResult, LogStatement, ServiceArchetype

# --- Language / framework detection -----------------------------------------

_MANIFEST_LANGUAGE_HINTS = {
    "pom.xml": "java",
    "build.gradle": "java",
    "build.gradle.kts": "kotlin",
    "package.json": "javascript",
    "go.mod": "go",
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "Cargo.toml": "rust",
}

_LOGGING_FRAMEWORK_MARKERS = {
    "java": [
        (re.compile(r"\borg\.slf4j\b"), "slf4j"),
        (re.compile(r"\blog4j\b", re.IGNORECASE), "log4j"),
        (re.compile(r"\bjava\.util\.logging\b"), "java.util.logging"),
    ],
    "python": [
        (re.compile(r"^import logging\b", re.MULTILINE), "logging"),
        (re.compile(r"\bstructlog\b"), "structlog"),
        (re.compile(r"\bloguru\b"), "loguru"),
    ],
    "javascript": [
        (re.compile(r"\bwinston\b"), "winston"),
        (re.compile(r"\bpino\b"), "pino"),
        (re.compile(r"\bbunyan\b"), "bunyan"),
    ],
    "go": [
        (re.compile(r"\blog/slog\b"), "slog"),
        (re.compile(r"\bzap\b"), "zap"),
        (re.compile(r"\blogrus\b"), "logrus"),
    ],
}

# --- Explicit call-site patterns, per language --------------------------

_EXPLICIT_CALL_PATTERNS = {
    "java": re.compile(r"\b(?:log|logger)\.(trace|debug|info|warn|error)\s*\(", re.IGNORECASE),
    "kotlin": re.compile(r"\b(?:log|logger)\.(trace|debug|info|warn|error)\s*\(", re.IGNORECASE),
    "python": re.compile(r"\b(?:log|logger|logging)\.(debug|info|warning|warn|error|critical)\s*\(", re.IGNORECASE),
    "javascript": re.compile(r"\b(?:console|log|logger)\.(trace|debug|info|warn|error)\s*\(", re.IGNORECASE),
    "go": re.compile(r"\b(?:log|logger)\.(Trace|Debug|Info|Warn|Error|Println|Printf)\s*\(", re.IGNORECASE),
}

# Framework annotations/decorators that emit a log line implicitly, per call.
_FRAMEWORK_ANNOTATION_PATTERNS = [
    re.compile(r"@Timed\b"),
    re.compile(r"@Logged\b"),
    re.compile(r"@Loggable\b"),
    re.compile(r"@log_call\b"),  # python decorator convention
]

# A config pattern that prints the same contextual field twice per line —
# the "subtle bug class" from the design doc (silent byte waste on every
# line). This looks for a pattern layout string with a repeated conversion
# specifier for a named field like %X{requestId} appearing twice.
_DUPLICATE_FIELD_CONFIG_PATTERN = re.compile(r"(%X\{(\w+)\}).*\1")

_TRACING_MARKERS = [
    (re.compile(r"\bopentelemetry\b", re.IGNORECASE), "opentelemetry"),
    (re.compile(r"\bio\.opentracing\b"), "opentracing"),
    (re.compile(r"\bzipkin\b", re.IGNORECASE), "zipkin"),
    (re.compile(r"\bjaeger\b", re.IGNORECASE), "jaeger"),
]

# Entry-point shapes worth flagging for archetype classification.
_HTTP_HANDLER_MARKERS = [
    re.compile(r"@(GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)\b"),
    re.compile(r"@app\.route\("),
    re.compile(r"\brouter\.(get|post|put|delete)\("),
]
_QUEUE_CONSUMER_MARKERS = [
    re.compile(r"@KafkaListener\b"),
    re.compile(r"@RabbitListener\b"),
    re.compile(r"\bsqs\b", re.IGNORECASE),
    re.compile(r"\bconsumer\.(poll|subscribe)\("),
]
_SCHEDULED_JOB_MARKERS = [
    re.compile(r"@Scheduled\b"),
    re.compile(r"\bcron\b", re.IGNORECASE),
    re.compile(r"@app\.task\b"),  # celery-style
]

# Directories never worth walking.
_SKIP_DIRS = {".git", "node_modules", "vendor", "target", "build", "dist", ".venv", "__pycache__"}


def detect_language_and_framework(repo_root: Path) -> tuple[str | None, str | None]:
    """Step 0.1: detect language + logging framework by scanning build
    manifests and imports.

    Returns (language, logging_framework); either may be None if undetermined.
    """
    language: str | None = None
    for manifest, lang in _MANIFEST_LANGUAGE_HINTS.items():
        if (repo_root / manifest).exists():
            language = lang
            break

    framework: str | None = None
    if language and language in _LOGGING_FRAMEWORK_MARKERS:
        sample_text = _sample_source_text(repo_root, language)
        for pattern, name in _LOGGING_FRAMEWORK_MARKERS[language]:
            if pattern.search(sample_text):
                framework = name
                break

    return language, framework


def _iter_source_files(repo_root: Path, limit: int = 4000):
    count = 0
    for path in repo_root.rglob("*"):
        if count >= limit:
            return
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in {".java", ".kt", ".py", ".js", ".ts", ".go", ".jsx", ".tsx"}:
            count += 1
            yield path


def _sample_source_text(repo_root: Path, language: str, max_files: int = 200) -> str:
    chunks: list[str] = []
    for i, path in enumerate(_iter_source_files(repo_root)):
        if i >= max_files:
            break
        try:
            chunks.append(path.read_text(errors="ignore"))
        except OSError:
            continue
    return "\n".join(chunks)


def find_explicit_call_sites(repo_root: Path, language: str | None) -> list[LogStatement]:
    """Step 1.1: explicit call sites (log.info(...), etc.)."""
    pattern = _EXPLICIT_CALL_PATTERNS.get(language or "", None)
    if pattern is None:
        return []
    results: list[LogStatement] = []
    for path in _iter_source_files(repo_root):
        try:
            lines = path.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            match = pattern.search(line)
            if match:
                results.append(
                    LogStatement(
                        file_path=str(path.relative_to(repo_root)),
                        line_number=i,
                        raw_text=line.strip(),
                        current_level=match.group(1).lower(),
                        source="explicit_call_site",
                    )
                )
    return results


def find_framework_annotation_emissions(repo_root: Path) -> list[LogStatement]:
    """Step 1.2: logs emitted implicitly by framework annotations/decorators
    (e.g. an @Timed/@Logged-style annotation that prints on every
    invocation)."""
    results: list[LogStatement] = []
    for path in _iter_source_files(repo_root):
        try:
            lines = path.read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            if any(p.search(line) for p in _FRAMEWORK_ANNOTATION_PATTERNS):
                results.append(
                    LogStatement(
                        file_path=str(path.relative_to(repo_root)),
                        line_number=i,
                        raw_text=line.strip(),
                        source="framework_annotation",
                    )
                )
    return results


def check_duplicate_field_config_bug(repo_root: Path) -> bool:
    """Step 0.4: a config pattern that prints the same contextual field
    twice per line (silent byte waste on every log line)."""
    config_globs = ["**/logback*.xml", "**/log4j2*.xml", "**/logging.conf", "**/logging.yaml", "**/logging.yml"]
    for glob in config_globs:
        for path in repo_root.glob(glob):
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            if _DUPLICATE_FIELD_CONFIG_PATTERN.search(text):
                return True
    return False


def check_tracing_coverage(repo_root: Path) -> tuple[bool, str | None]:
    """Step 0.5: check for distributed-tracing coverage — gates whether
    entry/exit log lines are safe to demote."""
    sample = _sample_source_text(repo_root, "java") + _sample_source_text(repo_root, "python")
    for pattern, name in _TRACING_MARKERS:
        if pattern.search(sample):
            return True, name
    # also check common dependency manifests directly
    for manifest in ("pom.xml", "build.gradle", "requirements.txt", "pyproject.toml", "package.json", "go.mod"):
        p = repo_root / manifest
        if p.exists():
            try:
                text = p.read_text(errors="ignore")
            except OSError:
                continue
            for pattern, name in _TRACING_MARKERS:
                if pattern.search(text):
                    return True, name
    return False, None


def classify_archetype(repo_root: Path) -> ServiceArchetype:
    """Step 0.2a: classify the service into an archetype. This determines
    which phase matters most — event-driven services can't blanket-demote
    per-event INFO logs (on-call depends on them), so Distill becomes the
    primary lever instead of line-level Refine."""
    has_http = False
    has_queue = False
    has_scheduled = False
    for path in _iter_source_files(repo_root):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        if not has_http and any(p.search(text) for p in _HTTP_HANDLER_MARKERS):
            has_http = True
        if not has_queue and any(p.search(text) for p in _QUEUE_CONSUMER_MARKERS):
            has_queue = True
        if not has_scheduled and any(p.search(text) for p in _SCHEDULED_JOB_MARKERS):
            has_scheduled = True
        if has_http and has_queue:
            break

    signals = sum([has_http, has_queue, has_scheduled])
    if signals >= 2:
        return ServiceArchetype.HYBRID
    if has_queue:
        return ServiceArchetype.EVENT_DRIVEN
    if has_scheduled:
        return ServiceArchetype.SCHEDULED
    if has_http:
        return ServiceArchetype.REQUEST_RESPONSE
    return ServiceArchetype.UNKNOWN


def discover_service(repo_root: Path) -> DiscoveryResult:
    """Run the full repo-only discovery pass (steps 0.1-0.5, 0.4, 1.1-1.2).

    Args:
        repo_root: Path to the root of the service's repository checkout.

    Returns:
        A DiscoveryResult with language/framework, archetype, tracing
        coverage, the duplicate-field config bug flag, and every log
        statement found by the explicit-call-site and framework-annotation
        scan passes. (Pattern-based and third-party-library passes are
        intentionally left for a follow-up iteration — see step 1.3/1.4 in
        the design doc; this covers the two passes that need no live
        traffic data to be useful.)
    """
    language, framework = detect_language_and_framework(repo_root)
    archetype = classify_archetype(repo_root)
    has_tracing, tracing_lib = check_tracing_coverage(repo_root)
    dup_bug = check_duplicate_field_config_bug(repo_root)

    statements = find_explicit_call_sites(repo_root, language)
    statements += find_framework_annotation_emissions(repo_root)

    # Tracing coverage is a service-wide signal in this pass; apply it to
    # every statement so the rules engine's entry/exit demotion rule (§9)
    # can use it per-statement without a second repo walk.
    if has_tracing:
        for s in statements:
            s.covered_by_tracing = True

    notes: list[str] = []
    if language is None:
        notes.append("Could not determine language from build manifests; scans may be incomplete.")
    if dup_bug:
        notes.append("Found a logging-config pattern that repeats the same %X{field} twice per line.")

    return DiscoveryResult(
        language=language,
        logging_framework=framework,
        archetype=archetype,
        has_tracing=has_tracing,
        tracing_library=tracing_lib,
        duplicate_field_config_bug=dup_bug,
        log_statements=statements,
        notes=notes,
    )
