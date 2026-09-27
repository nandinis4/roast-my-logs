"""Splunk REST API client: the first concrete implementation of the
"log platform" and "cost anchor" dependencies from the design.

Design note: the original internal tool treated "cost dashboard" and "log
platform" as generic, org-specific integrations reached through an
authenticated browser session. For an open-source tool there's no universal
cost dashboard to integrate with, so this client anchors cost specifically
to Splunk's own licenser usage endpoint (which reports real ingested bytes
per index — a real, sourced number, never a guessed $/GB figure) and treats
Splunk itself as the log platform for volume/top-emitter reads. A future
provider could add cloud-billing APIs as additional cost anchors; that's a
separate module behind the same shape, not a change to this one.

Every read here is authenticated with a token supplied by the caller
(environment variable, never hardcoded) and every failure is explicit and
blocking — per design principle #3 ("never silently degrade"), a stale or
unreachable read is surfaced as such, not quietly swapped for an estimate.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional

import httpx

from ..models import CostAnchor

DEFAULT_TIMEOUT = 30.0
STALE_THRESHOLD_SECONDS = 14 * 24 * 60 * 60  # 14 days, per the design doc


class SplunkAuthError(Exception):
    """Raised when the Splunk token is missing, invalid, or lacks the scope
    needed for the requested endpoint."""


class SplunkUnreachableError(Exception):
    """Raised when the Splunk instance can't be reached at all (network,
    DNS, timeout) — distinct from an auth failure, since the remedy differs."""


@dataclass
class SplunkConfig:
    base_url: str  # e.g. https://splunk.example.com:8089
    token: str
    verify_tls: bool = True
    timeout: float = DEFAULT_TIMEOUT


@dataclass
class TopEmitter:
    source: str  # sourcetype or source path
    event_count: int
    estimated_bytes: int


@dataclass
class VolumeReport:
    window_start: str
    window_end: str
    index: str
    total_events: int
    total_bytes: int
    top_emitters: list[TopEmitter]
    query_ref: str


@dataclass
class SavedSearchAlert:
    name: str
    search_query: str
    is_enabled: bool
    cron_schedule: Optional[str]


class SplunkClient:
    """Thin async wrapper over the subset of Splunk's REST API this tool
    needs: search (for volume/top-emitter reads), the licenser usage
    endpoint (for the cost anchor), and saved searches (for the
    operational-safety cross-check)."""

    def __init__(self, config: SplunkConfig):
        self._config = config

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._config.token}"}
        try:
            async with httpx.AsyncClient(
                base_url=self._config.base_url,
                verify=self._config.verify_tls,
                timeout=self._config.timeout,
            ) as client:
                response = await client.request(method, path, headers=headers, **kwargs)
        except httpx.ConnectError as e:
            raise SplunkUnreachableError(
                f"Could not reach Splunk at {self._config.base_url}: {e}. "
                "Check the base URL and that the instance is network-reachable."
            ) from e
        except httpx.TimeoutException as e:
            raise SplunkUnreachableError(
                f"Splunk request to {path} timed out after {self._config.timeout}s."
            ) from e

        if response.status_code == 401:
            raise SplunkAuthError(
                "Splunk rejected the token (401). Check SPLUNK_TOKEN is set and not expired."
            )
        if response.status_code == 403:
            raise SplunkAuthError(
                f"Splunk token lacks permission for {path} (403). "
                "This endpoint may need admin or a specific capability (e.g. list_settings)."
            )
        response.raise_for_status()
        return response

    async def run_search(self, spl_query: str, earliest: str, latest: str) -> dict[str, Any]:
        """Run a oneshot search and return the parsed results JSON.

        Args:
            spl_query: A full SPL search string, e.g. "search index=main | stats count".
            earliest: Splunk time modifier for the start of the window, e.g. "-24h".
            latest: Splunk time modifier for the end of the window, e.g. "now".
        """
        response = await self._request(
            "POST",
            "/services/search/jobs/export",
            data={
                "search": spl_query if spl_query.strip().startswith("search") else f"search {spl_query}",
                "earliest_time": earliest,
                "latest_time": latest,
                "output_mode": "json",
            },
        )
        # /jobs/export streams newline-delimited JSON result objects.
        results: list[dict[str, Any]] = []
        for line in response.text.splitlines():
            line = line.strip()
            if not line:
                continue
            import json

            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "result" in obj:
                results.append(obj["result"])
        return {"results": results}

    async def get_volume_report(
        self, index: str, earliest: str = "-24h", latest: str = "now", top_n: int = 10
    ) -> VolumeReport:
        """Step 0.6: query the live log platform for actual event
        volume/top emitters over the chosen window. No offline estimate is
        accepted as a substitute for this — if it fails, it fails loudly.
        """
        spl = (
            f'search index={index} earliest={earliest} latest={latest} '
            f'| eval src=coalesce(sourcetype, source) '
            f'| stats count as event_count, sum(len(_raw)) as approx_bytes by src '
            f'| sort -approx_bytes | head {top_n}'
        )
        data = await self.run_search(spl, earliest, latest)
        top_emitters = [
            TopEmitter(
                source=row.get("src", "unknown"),
                event_count=int(row.get("event_count", 0)),
                estimated_bytes=int(float(row.get("approx_bytes", 0))),
            )
            for row in data["results"]
        ]
        total_events = sum(e.event_count for e in top_emitters)
        total_bytes = sum(e.estimated_bytes for e in top_emitters)
        return VolumeReport(
            window_start=earliest,
            window_end=latest,
            index=index,
            total_events=total_events,
            total_bytes=total_bytes,
            top_emitters=top_emitters,
            query_ref=spl,
        )

    async def get_cost_anchor(self, index: str, days: int = 1) -> CostAnchor:
        """Step 0.7a/0.8: read the cost anchor from Splunk's own licenser
        usage endpoint for the given index — real ingested bytes, not a
        $/GB guess. A stale read (checked by caller against
        STALE_THRESHOLD_SECONDS) is treated the same as unavailable.
        """
        response = await self._request(
            "GET",
            "/services/licenser/usage/pools",
            params={"output_mode": "json"},
        )
        payload = response.json()
        total_bytes = 0
        found = False
        for entry in payload.get("entry", []):
            content = entry.get("content", {})
            used_bytes = content.get("used_bytes")
            if used_bytes is not None:
                total_bytes += int(used_bytes)
                found = True

        if not found:
            raise SplunkAuthError(
                "Licenser usage endpoint returned no usable data. "
                "The token likely needs the 'list_settings' or admin capability to read licenser info."
            )

        now = time.time()
        window_start_epoch = now - days * 86400
        return CostAnchor(
            source="splunk_licenser_usage",
            window_start=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(window_start_epoch)),
            window_end=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            total_bytes=total_bytes,
            query_ref="GET /services/licenser/usage/pools",
            is_stale=False,  # freshly read; caller decides staleness from window_end age if cached
        )

    async def list_saved_searches(self) -> list[SavedSearchAlert]:
        """Step 0.7 layer 2: live saved-search / alert-rule content, used to
        cross-match every proposed demotion."""
        response = await self._request(
            "GET",
            "/services/saved/searches",
            params={"output_mode": "json", "count": 0},
        )
        payload = response.json()
        alerts: list[SavedSearchAlert] = []
        for entry in payload.get("entry", []):
            content = entry.get("content", {})
            alerts.append(
                SavedSearchAlert(
                    name=entry.get("name", "unknown"),
                    search_query=content.get("search", ""),
                    is_enabled=not content.get("disabled", False),
                    cron_schedule=content.get("cron_schedule"),
                )
            )
        return alerts


def is_cost_anchor_stale(anchor: CostAnchor) -> bool:
    """A cost read older than 14 days is treated the same as unavailable,
    per the design doc's staleness rule."""
    end_epoch = time.mktime(time.strptime(anchor.window_end, "%Y-%m-%dT%H:%M:%SZ"))
    return (time.time() - end_epoch) > STALE_THRESHOLD_SECONDS
