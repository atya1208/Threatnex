from __future__ import annotations

import ipaddress
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from app.modules.enrichment.adapter_base import resolve_secret_from_env
from app.modules.iocs.validator import defang_value
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url

MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_SYSTEM_PROMPT = (
    "You are THREATNEX AI Research Assistant. Rules: "
    "1) Separate observed facts from analytical hypotheses. "
    "2) Cite supplied evidence labels like [S1], [S2] when available. "
    "3) Never claim certainty on threat attribution or assume missing data is benign. "
    "4) Never output executable exploit or malware scripts. "
    "5) Keep responses concise, structured, and suitable for analyst review."
)


def _run_normalizer(title: str, body: str) -> Any:
    from app.modules.processing.normalizer import process_content

    return process_content(title, body)


class AIProviderError(Exception):
    def __init__(self, message: str, *, status_kind: str = "error") -> None:
        super().__init__(message)
        self.status_kind = status_kind


@dataclass(frozen=True)
class AIInferenceResult:
    output_text: str
    model_used: str
    structured_output: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0


def validate_loopback_base_url(raw_url: str) -> str:
    """Strict M39 guard: http ONLY on localhost/127.0.0.1/::1 with explicit port."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "http":
        raise ValueError("Local loopback AI URL must use http:// scheme.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in AI base URL are forbidden.")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_loopback:
                raise ValueError("Non-loopback IP addresses are blocked for local AI mode.")
        except ValueError as exc:
            raise ValueError(
                "Local AI base URL must target localhost, 127.0.0.1, or ::1 only."
            ) from exc
    if parsed.port is None or not (1 <= parsed.port <= 65535):
        raise ValueError("Local AI base URL must include an explicit port (1..65535).")
    if parsed.query or parsed.fragment:
        raise ValueError("Local AI base URL must not include query strings or fragments.")
    return cleaned


def validate_external_base_url(raw_url: str) -> str:
    """HTTPS-only external API guard reusing M09 SSRF validation."""
    cleaned = raw_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise ValueError("External AI API base URL must use https:// scheme.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in external AI URL are forbidden.")
    try:
        return validate_outbound_url(cleaned, resolve_dns=False).url.rstrip("/")
    except SSRFBlockedError as exc:
        raise ValueError(f"External AI URL blocked by SSRF guard: {exc}") from None


def _defang_extracted_iocs(raw_iocs: dict[str, list[str]]) -> dict[str, list[str]]:
    type_map = {
        "ipv4": "ipv4",
        "domains": "domain",
        "urls": "url",
        "emails": "email",
        "hashes": "sha256",
    }
    out: dict[str, list[str]] = {}
    for bucket, vals in raw_iocs.items():
        ioc_t = type_map.get(bucket, "domain")
        safe_vals: list[str] = []
        for v in vals:
            if bucket == "hashes":
                safe_vals.append(v.lower())
            else:
                safe_vals.append(defang_value(ioc_t, v))
        out[bucket] = safe_vals
    return out


def _read_bounded_json(resp: httpx.Response) -> dict[str, Any]:
    body = resp.content
    if len(body) > MAX_RESPONSE_BYTES:
        raise AIProviderError("AI provider response exceeded 2 MiB safety limit.")
    try:
        data = resp.json()
    except ValueError as exc:
        raise AIProviderError(f"Invalid JSON from AI provider: {exc}") from None
    if not isinstance(data, dict):
        raise AIProviderError("AI provider returned unexpected non-object JSON payload.")
    return data


def _build_task_prompt(
    *,
    task_type: str,
    text: str,
    citations: list[dict[str, object]],
) -> str:
    cite_lines = [
        f"[S{idx + 1}] {c.get('label') or c.get('source_name')}"
        + (f" ({c.get('source_name')})" if c.get("source_name") else "")
        for idx, c in enumerate(citations[:10])
    ]
    cite_block = "\n".join(cite_lines) if cite_lines else "(No linked DB citations provided)"
    return (
        f"Task: {task_type}\n"
        f"Citations:\n{cite_block}\n\n"
        f"Analyst Context:\n{text}\n\n"
        "Respond clearly with Facts / Observations, Analytical Hypotheses, and Limitations."
    )


class BaseAIAdapter(ABC):
    provider_key: str

    @abstractmethod
    def check_health(
        self,
        *,
        base_url: str | None,
        timeout_seconds: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> tuple[str, str, list[str]]:
        """Return (health_status, message, models_detected)."""

    @abstractmethod
    def run_task(
        self,
        *,
        task_type: str,
        text: str,
        citations: list[dict[str, object]],
        mitre_catalog_labels: dict[str, str],
        base_url: str | None,
        model: str | None,
        timeout_seconds: int,
        max_output_tokens: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        input_truncated: bool,
        transport: httpx.BaseTransport | None = None,
    ) -> AIInferenceResult:
        """Execute one bounded task and return structured inference result."""


class OfflineDeterministicAdapter(BaseAIAdapter):
    provider_key = "offline_deterministic"

    def check_health(
        self,
        *,
        base_url: str | None,
        timeout_seconds: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> tuple[str, str, list[str]]:
        return (
            "healthy",
            "Deterministic offline engine ready (zero GPU, zero network, zero LLM cost).",
            ["m16-normalizer-rules"],
        )

    def run_task(
        self,
        *,
        task_type: str,
        text: str,
        citations: list[dict[str, object]],
        mitre_catalog_labels: dict[str, str],
        base_url: str | None,
        model: str | None,
        timeout_seconds: int,
        max_output_tokens: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        input_truncated: bool,
        transport: httpx.BaseTransport | None = None,
    ) -> AIInferenceResult:
        t0 = time.monotonic()
        processed = _run_normalizer("AI Context", text)
        defanged_iocs = _defang_extracted_iocs(processed.extracted_iocs)
        flat_ioc_count = sum(len(v) for v in defanged_iocs.values())
        mitre_candidates = [
            {
                "technique_id": tid,
                "name": mitre_catalog_labels.get(tid, "Not in local catalog"),
                "in_local_catalog": tid in mitre_catalog_labels,
            }
            for tid in processed.mitre_techniques
        ]
        warnings: list[str] = ["offline_deterministic (no LLM invoked)"]
        if input_truncated:
            warnings.append("input_truncated_to_provider_limit")
        if not citations:
            warnings.append("no_linked_db_citations")

        cite_str = (
            ", ".join(
                f"[S{i + 1}] {c.get('source_name', 'Record')}" for i, c in enumerate(citations)
            )
            if citations
            else "None attached"
        )
        lines: list[str] = [
            f"Mode: offline_deterministic (no LLM invoked) | Task: {task_type}",
            f"Grounded Citations: {cite_str}",
        ]
        if task_type == "extract_iocs":
            lines.append(f"Extracted IOCs (defanged): {flat_ioc_count} candidate(s).")
            for bucket, vals in defanged_iocs.items():
                if vals:
                    lines.append(f"- {bucket}: {', '.join(vals[:20])}")
            if processed.cve_ids:
                lines.append(f"- cves: {', '.join(processed.cve_ids[:20])}")
        elif task_type == "draft_attack_mapping":
            lines.append(
                f"Draft ATT&CK Candidates: {len(mitre_candidates)} technique ID(s) matched."
            )
            for cand in mitre_candidates:
                lines.append(f"- {cand['technique_id']}: {cand['name']}")
            if not mitre_candidates:
                lines.append("- No explicit TXXXX(.XXX) IDs found in supplied context.")
        elif task_type == "draft_report_section":
            snippet = processed.cleaned_text[:600].strip() or "(No text supplied)"
            lines.append("Draft Section (Analyst Review Required):")
            lines.append(snippet)
            if processed.cve_ids:
                lines.append(f"Referenced CVEs: {', '.join(processed.cve_ids[:15])}")
            if mitre_candidates:
                tids = ", ".join(c["technique_id"] for c in mitre_candidates[:10])
                lines.append(f"Draft ATT&CK IDs (Hypothesis): {tids}")
        else:
            snippet = processed.cleaned_text[:500].strip() or "(No text supplied)"
            lines.append(f"Key Context ({processed.word_count} words): {snippet}")
            lines.append(
                f"Signals found: {flat_ioc_count} IOC candidate(s), "
                f"{len(processed.cve_ids)} CVE(s), {len(mitre_candidates)} ATT&CK ID(s)."
            )

        lines.append(
            "Limitations: Deterministic extraction only. Does not infer intent, "
            "prove attribution, or replace analyst judgment."
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        return AIInferenceResult(
            output_text="\n".join(lines),
            model_used="offline_deterministic",
            structured_output={
                "mode": "offline_deterministic (no LLM invoked)",
                "extracted_iocs_defanged": defanged_iocs,
                "cve_ids": processed.cve_ids,
                "draft_attack_candidates": mitre_candidates,
                "input_truncated": input_truncated,
                "grounding_warnings": warnings,
            },
            duration_ms=duration_ms,
        )


class OllamaLocalAdapter(BaseAIAdapter):
    provider_key = "ollama_local"

    def check_health(
        self,
        *,
        base_url: str | None,
        timeout_seconds: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> tuple[str, str, list[str]]:
        if not base_url:
            return ("misconfigured", "Ollama base_url is not configured.", [])
        try:
            safe_base = validate_loopback_base_url(base_url)
        except ValueError as exc:
            return ("misconfigured", str(exc), [])
        try:
            with httpx.Client(
                timeout=min(timeout_seconds, 10),
                follow_redirects=False,
                transport=transport,
            ) as client:
                resp = client.get(f"{safe_base}/api/tags")
            if resp.status_code != 200:
                return ("unavailable", f"Ollama returned HTTP {resp.status_code}.", [])
            data = _read_bounded_json(resp)
            models = [
                str(m.get("name"))
                for m in (data.get("models") or [])
                if isinstance(m, dict) and m.get("name")
            ]
            return ("healthy", f"Ollama reachable ({len(models)} model(s)).", models[:30])
        except (httpx.HTTPError, AIProviderError) as exc:
            return ("unavailable", f"Local Ollama unreachable: {str(exc)[:160]}", [])

    def run_task(
        self,
        *,
        task_type: str,
        text: str,
        citations: list[dict[str, object]],
        mitre_catalog_labels: dict[str, str],
        base_url: str | None,
        model: str | None,
        timeout_seconds: int,
        max_output_tokens: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        input_truncated: bool,
        transport: httpx.BaseTransport | None = None,
    ) -> AIInferenceResult:
        if not base_url:
            raise AIProviderError("Ollama base_url is not configured.", status_kind="misconfigured")
        try:
            safe_base = validate_loopback_base_url(base_url)
        except ValueError as exc:
            raise AIProviderError(str(exc), status_kind="misconfigured") from None
        chosen_model = (model or "llama3.2:3b").strip()
        prompt = _build_task_prompt(task_type=task_type, text=text, citations=citations)
        t0 = time.monotonic()
        try:
            with httpx.Client(
                timeout=timeout_seconds,
                follow_redirects=False,
                transport=transport,
            ) as client:
                resp = client.post(
                    f"{safe_base}/api/chat",
                    json={
                        "model": chosen_model,
                        "messages": [
                            {"role": "system", "content": _SYSTEM_PROMPT},
                            {"role": "user", "content": prompt},
                        ],
                        "stream": False,
                        "options": {"num_predict": max_output_tokens},
                    },
                )
        except httpx.HTTPError as exc:
            raise AIProviderError(
                f"Local Ollama unreachable: {str(exc)[:180]}",
                status_kind="unavailable",
            ) from None
        if resp.status_code != 200:
            raise AIProviderError(
                f"Ollama chat failed (HTTP {resp.status_code}).",
                status_kind="unavailable",
            )
        data = _read_bounded_json(resp)
        msg = data.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise AIProviderError("Ollama returned empty message content.")
        processed = _run_normalizer("AI Output", f"{text}\n{content}")
        defanged = _defang_extracted_iocs(processed.extracted_iocs)
        duration_ms = int((time.monotonic() - t0) * 1000)
        return AIInferenceResult(
            output_text=content.strip(),
            model_used=str(data.get("model") or chosen_model),
            structured_output={
                "mode": "local_loopback_ollama",
                "extracted_iocs_defanged": defanged,
                "cve_ids": processed.cve_ids,
                "draft_attack_candidates": [
                    {
                        "technique_id": tid,
                        "name": mitre_catalog_labels.get(tid, "Not in local catalog"),
                        "in_local_catalog": tid in mitre_catalog_labels,
                    }
                    for tid in processed.mitre_techniques
                ],
                "input_truncated": input_truncated,
                "grounding_warnings": ["ai_draft_requires_analyst_review"]
                + (["input_truncated_to_provider_limit"] if input_truncated else []),
            },
            duration_ms=duration_ms,
        )


class OpenAICompatibleAdapter(BaseAIAdapter):
    def __init__(self, provider_key: str, *, is_external: bool) -> None:
        self.provider_key = provider_key
        self._is_external = is_external

    def _validate_url(self, base_url: str | None, *, resolve_dns: bool) -> str:
        if not base_url:
            raise ValueError(f"{self.provider_key} base_url is not configured.")
        if not self._is_external:
            return validate_loopback_base_url(base_url)
        cleaned = validate_external_base_url(base_url)
        if resolve_dns:
            try:
                validate_outbound_url(cleaned, resolve_dns=True)
            except SSRFBlockedError as exc:
                raise ValueError(f"External AI URL blocked by SSRF guard: {exc}") from None
        return cleaned

    def check_health(
        self,
        *,
        base_url: str | None,
        timeout_seconds: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        transport: httpx.BaseTransport | None = None,
    ) -> tuple[str, str, list[str]]:
        try:
            safe_base = self._validate_url(base_url, resolve_dns=False)
        except ValueError as exc:
            return ("misconfigured", str(exc), [])
        if self._is_external:
            if auth_mode == "bearer_env" and not resolve_secret_from_env(secret_env_var_name):
                return ("misconfigured", "Required API key environment variable is not set.", [])
            return ("healthy", f"External HTTPS endpoint configured ({safe_base}).", [])
        try:
            with httpx.Client(
                timeout=min(timeout_seconds, 10),
                follow_redirects=False,
                transport=transport,
            ) as client:
                resp = client.get(f"{safe_base}/v1/models")
            if resp.status_code != 200:
                return ("unavailable", f"Local endpoint returned HTTP {resp.status_code}.", [])
            data = _read_bounded_json(resp)
            models = [
                str(m.get("id"))
                for m in (data.get("data") or [])
                if isinstance(m, dict) and m.get("id")
            ]
            return (
                "healthy",
                f"Local OpenAI-compatible server reachable ({len(models)}).",
                models[:30],
            )
        except (httpx.HTTPError, AIProviderError) as exc:
            return ("unavailable", f"Local endpoint unreachable: {str(exc)[:160]}", [])

    def run_task(
        self,
        *,
        task_type: str,
        text: str,
        citations: list[dict[str, object]],
        mitre_catalog_labels: dict[str, str],
        base_url: str | None,
        model: str | None,
        timeout_seconds: int,
        max_output_tokens: int,
        auth_mode: str,
        secret_env_var_name: str | None,
        input_truncated: bool,
        transport: httpx.BaseTransport | None = None,
    ) -> AIInferenceResult:
        try:
            safe_base = self._validate_url(
                base_url,
                resolve_dns=(self._is_external and transport is None),
            )
        except ValueError as exc:
            raise AIProviderError(str(exc), status_kind="misconfigured") from None

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if auth_mode == "bearer_env":
            secret = resolve_secret_from_env(secret_env_var_name)
            if not secret:
                raise AIProviderError(
                    "Configured secret environment variable is not set.",
                    status_kind="misconfigured",
                )
            headers["Authorization"] = f"Bearer {secret}"

        chosen_model = (model or "local-model").strip()
        prompt = _build_task_prompt(task_type=task_type, text=text, citations=citations)
        t0 = time.monotonic()
        try:
            with httpx.Client(
                timeout=timeout_seconds,
                follow_redirects=False,
                transport=transport,
            ) as client:
                resp = client.post(
                    f"{safe_base}/v1/chat/completions",
                    headers=headers,
                    json={
                        "model": chosen_model,
                        "messages": [
                            {"role": "system", "content": _SYSTEM_PROMPT},
                            {"role": "user", "content": prompt},
                        ],
                        "stream": False,
                        "max_tokens": max_output_tokens,
                    },
                )
        except httpx.HTTPError as exc:
            raise AIProviderError(
                f"AI endpoint unreachable: {str(exc)[:180]}",
                status_kind="unavailable",
            ) from None
        if resp.status_code != 200:
            raise AIProviderError(
                f"AI completion failed (HTTP {resp.status_code}).",
                status_kind="unavailable",
            )
        data = _read_bounded_json(resp)
        choices = data.get("choices")
        content = None
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = choices[0].get("message")
            if isinstance(msg, dict):
                content = msg.get("content")
        if not isinstance(content, str) or not content.strip():
            raise AIProviderError("AI endpoint returned empty completion choices.")
        processed = _run_normalizer("AI Output", f"{text}\n{content}")
        defanged = _defang_extracted_iocs(processed.extracted_iocs)
        duration_ms = int((time.monotonic() - t0) * 1000)
        return AIInferenceResult(
            output_text=content.strip(),
            model_used=str(data.get("model") or chosen_model),
            structured_output={
                "mode": "external_api" if self._is_external else "local_loopback_openai",
                "extracted_iocs_defanged": defanged,
                "cve_ids": processed.cve_ids,
                "draft_attack_candidates": [
                    {
                        "technique_id": tid,
                        "name": mitre_catalog_labels.get(tid, "Not in local catalog"),
                        "in_local_catalog": tid in mitre_catalog_labels,
                    }
                    for tid in processed.mitre_techniques
                ],
                "input_truncated": input_truncated,
                "grounding_warnings": ["ai_draft_requires_analyst_review"]
                + (["input_truncated_to_provider_limit"] if input_truncated else []),
            },
            duration_ms=duration_ms,
        )


ADAPTER_REGISTRY: dict[str, BaseAIAdapter] = {
    "offline_deterministic": OfflineDeterministicAdapter(),
    "ollama_local": OllamaLocalAdapter(),
    "llamacpp_local": OpenAICompatibleAdapter("llamacpp_local", is_external=False),
    "openai_compatible_local": OpenAICompatibleAdapter(
        "openai_compatible_local", is_external=False
    ),
    "external_openai_compatible": OpenAICompatibleAdapter(
        "external_openai_compatible", is_external=True
    ),
}


def check_local_runtime_health(
    *,
    provider: str,
    base_url: str | None = None,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, object]:
    """Bounded (<=3s), loopback-safe health & model availability probe."""
    bounded_timeout = min(max(float(timeout_seconds), 0.5), 3.0)
    t0 = time.monotonic()
    if provider == "offline_deterministic":
        return {
            "provider": provider,
            "reachable": True,
            "available_models": ["offline_deterministic"],
            "latency_ms": max(0, int((time.monotonic() - t0) * 1000)),
            "fallback_ready": True,
            "error": None,
        }

    default_url = (
        "http://127.0.0.1:11434" if provider == "ollama_local" else "http://127.0.0.1:8080"
    )
    target_base = (base_url or default_url).strip()
    try:
        safe_base = validate_loopback_base_url(target_base)
    except ValueError as exc:
        return {
            "provider": provider,
            "reachable": False,
            "available_models": [],
            "latency_ms": max(0, int((time.monotonic() - t0) * 1000)),
            "fallback_ready": True,
            "error": str(exc)[:200],
        }

    adapter = ADAPTER_REGISTRY.get(provider)
    if adapter is None:
        return {
            "provider": provider,
            "reachable": False,
            "available_models": [],
            "latency_ms": 0,
            "fallback_ready": True,
            "error": f"Unknown provider '{provider}'.",
        }

    try:
        health_status, msg, models = adapter.check_health(
            base_url=safe_base,
            timeout_seconds=int(max(1, round(bounded_timeout))),
            auth_mode="none",
            secret_env_var_name=None,
            transport=transport,
        )
        return {
            "provider": provider,
            "reachable": health_status == "healthy",
            "available_models": models[:25],
            "latency_ms": max(0, int((time.monotonic() - t0) * 1000)),
            "fallback_ready": True,
            "error": None if health_status == "healthy" else str(msg)[:200],
        }
    except Exception:
        return {
            "provider": provider,
            "reachable": False,
            "available_models": [],
            "latency_ms": max(0, int((time.monotonic() - t0) * 1000)),
            "fallback_ready": True,
            "error": "Local runtime unreachable; offline deterministic fallback ready.",
        }
