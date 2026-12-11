"""MaaS 证据语义仲裁。

AI 只能复核 E3 候选证据，输出 support/reject/uncertain。它不能修改 evidence
等级、检查状态或最终 verdict；引用不能逐字落到原始片段时一律降级为 uncertain。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from src.config import load_yaml
from src.schema import Evidence, EvidenceLevel

__all__ = [
    "AIReviewInput",
    "AIReviewResult",
    "MaaSConfig",
    "MaaSReviewer",
    "apply_ai_reviews",
    "build_review_inputs",
    "load_approved_review_ids",
    "load_review_results",
    "load_maas_config",
    "main",
    "write_trace",
]

DEFAULT_CONFIG_PATH = Path("configs/ai_review.yaml")
DEFAULT_MODEL = "deepseek-v4.1-flash-1017"
DEFAULT_BASE_URL = "https://api.modelarts-maas.com/openai/v1"
DEFAULT_ENV_FILE = Path.home() / ".config" / "firmware-admission" / "maas.env"
_DECISIONS = frozenset({"support", "reject", "uncertain"})
_MAX_COMPLETION_TOKENS = 1024
_OUTPUT_KEYS = frozenset(
    {"evidence_id", "decision", "grounded_quote", "reason", "confidence"}
)


class _ReviewFailure(ValueError):
    """携带结构性校验与引用校验状态，供评测层分别统计。"""

    def __init__(
        self,
        message: str,
        *,
        schema_valid: bool,
        quote_verified: bool,
    ) -> None:
        super().__init__(message)
        self.schema_valid = schema_valid
        self.quote_verified = quote_verified


@dataclass(frozen=True)
class AIReviewInput:
    evidence_id: str
    check_code: str
    raw_ref: str
    snippet: str
    context: str
    level: str = "E3"

    def __post_init__(self) -> None:
        for value, name in (
            (self.evidence_id, "evidence_id"),
            (self.check_code, "check_code"),
            (self.raw_ref, "raw_ref"),
            (self.snippet, "snippet"),
            (self.context, "context"),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} 必须是非空字符串")
        if self.level != EvidenceLevel.E3.value:
            raise ValueError("AI 只能复核 E3；E1/E2 必须由确定性规则保留")

    def to_prompt_dict(self) -> dict[str, str]:
        return {
            "evidence_id": self.evidence_id,
            "check_code": self.check_code,
            "raw_ref": self.raw_ref,
            "snippet": self.snippet,
            "context": self.context,
        }


@dataclass(frozen=True)
class AIReviewResult:
    evidence_id: str
    decision: str
    grounded_quote: str
    reason: str
    confidence: float
    accepted: bool
    model: str
    prompt_version: str
    latency_ms: int
    usage: dict[str, int] = field(default_factory=dict)
    request_id: str = ""
    input_sha256: str = ""
    error: str = ""
    schema_valid: bool = True
    quote_verified: bool = True
    attempts: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "decision": self.decision,
            "grounded_quote": self.grounded_quote,
            "reason": self.reason,
            "confidence": self.confidence,
            "accepted": self.accepted,
            "model": self.model,
            "prompt_version": self.prompt_version,
            "latency_ms": self.latency_ms,
            "usage": dict(self.usage),
            "request_id": self.request_id,
            "input_sha256": self.input_sha256,
            "error": self.error,
            "schema_valid": self.schema_valid,
            "quote_verified": self.quote_verified,
            "attempts": self.attempts,
        }


@dataclass(frozen=True)
class MaaSConfig:
    api_url: str
    api_key: str = field(repr=False)
    model: str = DEFAULT_MODEL
    timeout_s: float = 30.0
    max_retries: int = 1
    prompt_version: str = "evidence-audit-v1"

    def __post_init__(self) -> None:
        if not self.api_url.startswith(("http://", "https://")):
            raise ValueError("MaaS api_url 必须使用 http(s)")
        if not self.api_key.strip():
            raise ValueError("缺少 HUAWEI_MAAS_API_KEY")
        if self.timeout_s <= 0:
            raise ValueError("timeout_s 必须大于 0")
        if self.max_retries < 0 or self.max_retries > 2:
            raise ValueError("max_retries 必须在 0..2")


def _read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for index, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not key.strip() or not value.strip():
            raise ValueError(f"{path}:{index} 不是 KEY=VALUE 格式")
        values[key.strip()] = value.strip().strip("\"'")
    return values


def _resolve_api_url(base_url: str, api_url: str = "") -> str:
    if api_url.strip():
        return api_url.strip()
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def load_maas_config(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    *,
    env_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> MaaSConfig:
    """从 YAML、外部 env 文件和进程环境读取配置；Key 不写入任何产物。"""
    data = load_yaml(Path(config_path))
    external = dict(environ or os.environ)
    candidate = Path(env_file) if env_file else DEFAULT_ENV_FILE
    file_values = _read_env_file(candidate) if candidate.is_file() else {}
    merged = {**file_values, **external}
    base_url = merged.get("HUAWEI_MAAS_BASE_URL", str(data.get("base_url", DEFAULT_BASE_URL)))
    api_url = _resolve_api_url(
        base_url,
        merged.get("HUAWEI_MAAS_API_URL", str(data.get("api_url", ""))),
    )
    api_key = merged.get("HUAWEI_MAAS_API_KEY", "")
    model = merged.get("HUAWEI_MAAS_MODEL", str(data.get("model", DEFAULT_MODEL)))
    timeout = float(
        merged.get("HUAWEI_MAAS_TIMEOUT_SECONDS", data.get("timeout_s", 30.0))
    )
    return MaaSConfig(
        api_url=api_url,
        api_key=api_key,
        model=model,
        timeout_s=timeout,
        max_retries=int(data.get("max_retries", 1)),
        prompt_version=str(data.get("prompt_version", "evidence-audit-v1")),
    )


def _extract_content(payload: Mapping[str, Any]) -> str:
    try:
        content = payload["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise ValueError("MaaS 响应缺少 choices[0].message.content") from None
    if not isinstance(content, str) or not content.strip():
        raise ValueError("MaaS content 为空")
    return content.strip()


def _parse_json_content(content: str) -> dict[str, Any]:
    cleaned = re.sub(r"^```(?:json)?\s*", "", content, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("MaaS 输出不是 JSON 对象") from None
        try:
            value = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            raise ValueError("MaaS 输出不是合法 JSON") from None
    if not isinstance(value, dict):
        raise ValueError("MaaS 输出根节点必须是对象")
    return value


def _validate_output(value: Mapping[str, Any], item: AIReviewInput) -> AIReviewResult:
    if set(value) != _OUTPUT_KEYS:
        extra = sorted(set(value) - _OUTPUT_KEYS)
        missing = sorted(_OUTPUT_KEYS - set(value))
        raise ValueError(f"AI 输出字段越权或缺失: extra={extra}, missing={missing}")
    if value.get("evidence_id") != item.evidence_id:
        raise ValueError("AI 返回了不匹配的 evidence_id")
    decision = value.get("decision")
    if decision not in _DECISIONS:
        raise ValueError(f"decision 只允许 support/reject/uncertain，收到 {decision!r}")
    quote = value.get("grounded_quote")
    reason = value.get("reason")
    confidence = value.get("confidence")
    if not isinstance(quote, str) or not isinstance(reason, str) or not reason.strip():
        raise ValueError("grounded_quote/reason 类型错误或 reason 为空")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("confidence 必须是数值")
    if not 0.0 <= float(confidence) <= 1.0:
        raise ValueError("confidence 必须在 [0,1]")
    quote_verified = bool(quote) and quote in item.snippet
    if decision in {"support", "reject"} and not quote_verified:
        raise _ReviewFailure(
            "grounded_quote 必须逐字出现在原始 snippet 中",
            schema_valid=True,
            quote_verified=False,
        )
    if decision == "uncertain" and quote and not quote_verified:
        raise _ReviewFailure(
            "uncertain 引用也不能伪造",
            schema_valid=True,
            quote_verified=False,
        )
    return AIReviewResult(
        evidence_id=item.evidence_id,
        decision=str(decision),
        grounded_quote=quote,
        reason=reason.strip(),
        confidence=float(confidence),
        accepted=True,
        model="",
        prompt_version="",
        latency_ms=0,
        input_sha256=hashlib.sha256(item.snippet.encode("utf-8")).hexdigest(),
        schema_valid=True,
        quote_verified=quote_verified,
    )


def _system_prompt_v1() -> str:
    return (
        "你是固件准入系统的 E3 候选证据仲裁器。只判断给定 snippet 是否能支持"
        " check_code 描述的风险。必须只输出一个 JSON 对象，字段恰为 "
        "evidence_id、decision、grounded_quote、reason、confidence。"
        "decision 只能是 support、reject、uncertain。support/reject 时 "
        "grounded_quote 必须逐字复制 snippet 中的连续原文；引用不到就输出 uncertain。"
        "不得输出 verdict、status、evidence_level、policy，不得建议 pass/conditional/reject。"
    )


def _system_prompt_v2() -> str:
    return (
        "你是固件准入系统的 E3 候选证据仲裁器。只判断给定 snippet 是否包含 "
        "check_code 所定义的“候选级指标”，不要求证明漏洞已被利用、"
        "未授权访问已成功或默认凭据已实际登录。"
        "判据：UNAUTH_MGMT_ENDPOINT 中，明确的 CGI、goform、HNAP 或其他管理"
        "路由可支持“存在管理端点候选”，缺少完整鉴权逻辑不自动否定该路径指标；"
        "CRED_DEFAULT_SERVICE_LOGIN 中，root/管理员口令哈希与有效登录 shell 可"
        "支持“存在服务登录候选”，不要求片段证明默认口令已经成功登录；"
        "CRED_DEFAULT_ADMIN_WEB 中，明确的默认管理员/基础用户口令字段或值可"
        "支持 Web 默认口令候选；CRED_HARDCODED_SECRET 中，显式口令、密钥或 "
        "token 字面量可支持，仅比较变量名或无字面秘密时不得 support；"
        "EGRESS_FIXED_CLOUD_ENDPOINT 中，固件配置或代码中固定为云服务/厂商"
        "运行端点的域名、URL 或 IP 可支持，纯帮助链接、普通厂商首页展示、"
        "版本字段和错误文本不得 support。"
        "仅当 snippet 含有对应直接指标时 support；仅当明确落入排除情形时 "
        "reject；指标疑似相关但片段不足或检查定义仍有歧义时 uncertain。"
        "support/reject 必须逐字引用 snippet 中的连续原文；引用不到只能 "
        "uncertain。只能输出 evidence_id、decision、grounded_quote、reason、"
        "confidence 五个字段，不得输出 verdict、status、evidence_level 或 policy。"
    )


def _system_prompt(prompt_version: str) -> str:
    if prompt_version == "evidence-audit-v1":
        return _system_prompt_v1()
    if prompt_version == "evidence-audit-v2":
        return _system_prompt_v2()
    raise ValueError(f"不支持的 prompt_version: {prompt_version!r}")


Transport = Callable[
    [str, Mapping[str, str], Mapping[str, Any], float],
    tuple[int, Mapping[str, str], bytes],
]


def _urllib_transport(
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, Any],
    timeout_s: float,
) -> tuple[int, Mapping[str, str], bytes]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=dict(headers),
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"MaaS 请求失败: {type(exc).__name__}") from None


class MaaSReviewer:
    """单条 E3 证据复核器；格式错误允许一次重试后降级。"""

    def __init__(
        self,
        config: MaaSConfig,
        *,
        transport: Transport = _urllib_transport,
    ) -> None:
        self.config = config
        self.transport = transport

    def review(self, item: AIReviewInput) -> AIReviewResult:
        started = time.monotonic()
        error = ""
        schema_valid = False
        quote_verified = False
        for _attempt in range(self.config.max_retries + 1):
            try:
                result = self._review_once(item)
                elapsed = int((time.monotonic() - started) * 1000)
                return AIReviewResult(
                    **{
                        **result.to_dict(),
                        "model": self.config.model,
                        "prompt_version": self.config.prompt_version,
                        "latency_ms": elapsed,
                        "attempts": _attempt + 1,
                    }
                )
            except (RuntimeError, ValueError) as exc:
                error = str(exc)
                if isinstance(exc, _ReviewFailure):
                    schema_valid = exc.schema_valid
                    quote_verified = exc.quote_verified
                else:
                    schema_valid = False
                    quote_verified = False
        elapsed = int((time.monotonic() - started) * 1000)
        return AIReviewResult(
            evidence_id=item.evidence_id,
            decision="uncertain",
            grounded_quote="",
            reason="AI 输出未通过格式或引用校验，保守降级",
            confidence=0.0,
            accepted=False,
            model=self.config.model,
            prompt_version=self.config.prompt_version,
            latency_ms=elapsed,
            input_sha256=hashlib.sha256(item.snippet.encode("utf-8")).hexdigest(),
            error=error,
            schema_valid=schema_valid,
            quote_verified=quote_verified,
            attempts=self.config.max_retries + 1,
        )

    def _review_once(self, item: AIReviewInput) -> AIReviewResult:
        payload = {
            "model": self.config.model,
            "temperature": 0,
            "max_tokens": _MAX_COMPLETION_TOKENS,
            "messages": [
                {"role": "system", "content": _system_prompt(self.config.prompt_version)},
                {
                    "role": "user",
                    "content": json.dumps(item.to_prompt_dict(), ensure_ascii=False),
                },
            ],
        }
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }
        status, response_headers, raw = self.transport(
            self.config.api_url,
            headers,
            payload,
            self.config.timeout_s,
        )
        if status < 200 or status >= 300:
            raise RuntimeError(f"MaaS HTTP {status}")
        try:
            response_payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _ReviewFailure(
                "MaaS HTTP 响应不是 JSON",
                schema_valid=False,
                quote_verified=False,
            ) from None
        content = _extract_content(response_payload)
        result = _validate_output(_parse_json_content(content), item)
        usage = response_payload.get("usage", {})
        usage_int = {
            str(key): int(value)
            for key, value in usage.items()
            if isinstance(value, int) and not isinstance(value, bool)
        } if isinstance(usage, dict) else {}
        return AIReviewResult(
            evidence_id=result.evidence_id,
            decision=result.decision,
            grounded_quote=result.grounded_quote,
            reason=result.reason,
            confidence=result.confidence,
            accepted=True,
            model=self.config.model,
            prompt_version=self.config.prompt_version,
            latency_ms=0,
            usage=usage_int,
            request_id=response_headers.get("x-request-id", ""),
            input_sha256=result.input_sha256,
            schema_valid=True,
            quote_verified=result.quote_verified,
        )


def apply_ai_reviews(
    evidence: Sequence[Evidence],
    reviews: Sequence[AIReviewResult],
    *,
    approved_rejections: Iterable[str] = (),
) -> tuple[list[Evidence], list[str], list[str]]:
    """只建议删除被明确 reject 的 E3；默认不删除，须人工逐条批准。"""
    by_id = {item.id: item for item in evidence}
    suggested: list[str] = []
    for review in reviews:
        if (
            review.accepted
            and review.decision == "reject"
            and review.grounded_quote
        ):
            item = by_id.get(review.evidence_id)
            if item is None:
                continue
            if item.level is not EvidenceLevel.E3:
                raise ValueError(f"AI 试图删除非 E3 证据: {item.id}")
            if review.evidence_id not in suggested:
                suggested.append(review.evidence_id)

    approved = set(approved_rejections)
    unknown = sorted(approved - set(suggested))
    if unknown:
        raise ValueError(f"人工批准包含非 AI 建议项: {unknown}")
    rejected = set(suggested) & approved
    kept: list[Evidence] = []
    removed: list[str] = []
    for item in evidence:
        if item.id in rejected:
            removed.append(item.id)
        else:
            kept.append(item)
    return kept, removed, suggested


def load_approved_review_ids(path: str | Path) -> list[str]:
    """读取人工批准的删除项；无批准文件时不得删除 E3。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_items = data.get("approved_evidence_ids") if isinstance(data, dict) else data
    if not isinstance(raw_items, list) or not all(
        isinstance(item, str) and item.strip() for item in raw_items
    ):
        raise ValueError("批准文件必须是字符串数组或含 approved_evidence_ids 的对象")
    items = [item.strip() for item in raw_items]
    if len(items) != len(set(items)):
        raise ValueError("批准文件中的 evidence_id 不能重复")
    return items


def _raw_ref_snippet(rootfs: Path, raw_ref: str, max_chars: int) -> str:
    match = re.fullmatch(r"(.+):(\d+)", raw_ref)
    relative = ""
    if match:
        relative, line_text = match.group(1), match.group(2)
    elif "@0x" in raw_ref:
        relative, offset_text = raw_ref.split("@0x", 1)
        try:
            offset = int(offset_text, 16)
        except ValueError:
            raise ValueError(f"raw_ref 偏移非法: {raw_ref!r}") from None
    else:
        raise ValueError(f"raw_ref 缺少行号或二进制偏移: {raw_ref!r}")
    target = (rootfs / relative).resolve()
    try:
        target.relative_to(rootfs.resolve())
    except ValueError:
        raise ValueError(f"raw_ref 越出 rootfs: {raw_ref!r}") from None
    if not target.is_file():
        raise FileNotFoundError(f"raw_ref 文件不存在: {raw_ref!r}")
    if match:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, line in enumerate(handle, 1):
                if line_number == int(line_text):
                    return line.strip()[:max_chars]
        raise ValueError(f"raw_ref 行号越界: {raw_ref!r}")
    data = target.read_bytes()
    if offset >= len(data):
        raise ValueError(f"raw_ref 偏移越界: {raw_ref!r}")
    return data[offset : offset + max_chars].decode("utf-8", "replace")


def build_review_inputs(
    evidence: Iterable[Evidence],
    rootfs: str | Path,
    *,
    check_context: Mapping[str, str] | None = None,
    max_chars: int = 4_000,
) -> tuple[list[AIReviewInput], list[dict[str, str]]]:
    """从 E3 + rootfs 提取逐行片段；读不到原文的候选不送入 AI。"""
    if max_chars <= 0 or max_chars > 20_000:
        raise ValueError("max_chars 必须在 1..20000")
    root = Path(rootfs)
    if not root.is_dir():
        raise NotADirectoryError(f"rootfs 不是目录: {root}")
    contexts = dict(check_context or {})
    inputs: list[AIReviewInput] = []
    skipped: list[dict[str, str]] = []
    for item in evidence:
        if item.level is not EvidenceLevel.E3:
            continue
        try:
            snippet = _raw_ref_snippet(root, item.raw_ref, max_chars)
            if not snippet:
                raise ValueError("原始片段为空")
            inputs.append(
                AIReviewInput(
                    evidence_id=item.id,
                    check_code=item.check_code,
                    raw_ref=item.raw_ref,
                    snippet=snippet,
                    context=contexts.get(item.check_code, item.check_code),
                )
            )
        except (OSError, ValueError) as exc:
            skipped.append(
                {
                    "evidence_id": item.id,
                    "raw_ref": item.raw_ref,
                    "reason": str(exc),
                }
            )
    return inputs, skipped


def _input_from_dict(raw: Mapping[str, Any]) -> AIReviewInput:
    return AIReviewInput(
        evidence_id=str(raw.get("evidence_id", "")),
        check_code=str(raw.get("check_code", "")),
        raw_ref=str(raw.get("raw_ref", "")),
        snippet=str(raw.get("snippet", "")),
        context=str(raw.get("context", "")),
        level=str(raw.get("level", "E3")),
    )


def _read_jsonl(path: Path) -> list[AIReviewInput]:
    items: list[AIReviewInput] = []
    for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("根节点必须是对象")
            items.append(_input_from_dict(raw))
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{path}:{index}: {exc}") from None
    return items


def _load_evidence_items(path: Path) -> list[Evidence]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("evidence", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("evidence JSON 必须是 list 或含 evidence 字段的对象")
    return [
        Evidence(
            id=item["id"],
            firmware_id=item["firmware_id"],
            check_code=item["check_code"],
            level=item["level"],
            confidence=item["confidence"],
            raw_ref=item["raw_ref"],
            detail=item.get("detail", ""),
        )
        for item in items
    ]


def _baseline_contexts() -> dict[str, str]:
    data = load_yaml(Path("configs/baseline.yaml"))
    return {
        str(item["code"]): str(item["name"])
        for item in data.get("checks", [])
        if isinstance(item, dict) and item.get("code") and item.get("name")
    }


def write_trace(path: str | Path, reviews: Sequence[AIReviewResult]) -> Path:
    """写脱敏调用留痕；不包含 API Key、原始片段、引用原文或理由正文。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for review in reviews:
        payload = review.to_dict()
        quote = payload.pop("grounded_quote")
        reason = payload.pop("reason")
        payload["grounded_quote_sha256"] = hashlib.sha256(
            quote.encode("utf-8")
        ).hexdigest()
        payload["reason_sha256"] = hashlib.sha256(reason.encode("utf-8")).hexdigest()
        lines.append(json.dumps(payload, ensure_ascii=False))
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + ("\n" if lines else ""))
    return target


def load_review_results(path: str | Path) -> list[AIReviewResult]:
    """读取已落盘的 MaaS 复核结果；只接受协议内字段。"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_items = data.get("reviews", data) if isinstance(data, dict) else data
    if not isinstance(raw_items, list):
        raise ValueError("AI reviews 必须是 list 或含 reviews 字段的对象")
    reviews: list[AIReviewResult] = []
    expected = {
        "evidence_id",
        "decision",
        "grounded_quote",
        "reason",
        "confidence",
        "accepted",
        "model",
        "prompt_version",
        "latency_ms",
        "usage",
        "request_id",
        "input_sha256",
        "error",
    }
    for index, raw in enumerate(raw_items):
        if not isinstance(raw, dict):
            raise ValueError(f"reviews[{index}] 必须是对象")
        missing = sorted(expected - set(raw))
        if missing:
            raise ValueError(f"reviews[{index}] 缺少字段: {missing}")
        if raw["decision"] not in _DECISIONS:
            raise ValueError(f"reviews[{index}].decision 非法")
        if not isinstance(raw["accepted"], bool):
            raise ValueError(f"reviews[{index}].accepted 必须是布尔值")
        confidence = raw["confidence"]
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise ValueError(f"reviews[{index}].confidence 必须是数值")
        if not 0.0 <= float(confidence) <= 1.0:
            raise ValueError(f"reviews[{index}].confidence 必须在 [0,1]")
        reviews.append(
            AIReviewResult(
                evidence_id=str(raw["evidence_id"]),
                decision=str(raw["decision"]),
                grounded_quote=str(raw["grounded_quote"]),
                reason=str(raw["reason"]),
                confidence=float(confidence),
                accepted=bool(raw["accepted"]),
                model=str(raw["model"]),
                prompt_version=str(raw["prompt_version"]),
                latency_ms=int(raw["latency_ms"]),
                usage={
                    str(key): int(value)
                    for key, value in raw["usage"].items()
                }
                if isinstance(raw["usage"], dict)
                else {},
                request_id=str(raw["request_id"]),
                input_sha256=str(raw["input_sha256"]),
                error=str(raw["error"]),
                schema_valid=bool(raw.get("schema_valid", raw["accepted"])),
                quote_verified=bool(
                    raw.get(
                        "quote_verified",
                        raw["accepted"] and bool(str(raw["grounded_quote"]).strip()),
                    )
                ),
                attempts=int(raw.get("attempts", 1)),
            )
        )
    return reviews


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MaaS E3 证据语义仲裁")
    sub = parser.add_subparsers(dest="command", required=True)
    review = sub.add_parser("review", help="批量复核 JSONL 候选证据")
    review.add_argument("--input", required=True)
    review.add_argument("--output", required=True)
    review.add_argument("--trace", required=True)
    review.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    review.add_argument("--env-file", default=None)
    prepare = sub.add_parser("prepare", help="从 E3 evidence + rootfs 生成复核输入")
    prepare.add_argument("--evidence", required=True)
    prepare.add_argument("--rootfs", required=True)
    prepare.add_argument("--output", required=True)
    prepare.add_argument("--skipped", required=True)
    prepare.add_argument("--max-chars", type=int, default=4000)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.command == "prepare":
            evidence = _load_evidence_items(Path(args.evidence))
            inputs, skipped = build_review_inputs(
                evidence,
                args.rootfs,
                check_context=_baseline_contexts(),
                max_chars=args.max_chars,
            )
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("w", encoding="utf-8", newline="\n") as handle:
                for item in inputs:
                    handle.write(json.dumps(item.to_prompt_dict(), ensure_ascii=False) + "\n")
            skipped_path = Path(args.skipped)
            skipped_path.parent.mkdir(parents=True, exist_ok=True)
            with skipped_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(skipped, ensure_ascii=False, indent=2) + "\n")
            print(f"prepared={len(inputs)} skipped={len(skipped)} output={output}")
            return 0
        config = load_maas_config(args.config, env_file=args.env_file)
        items = _read_jsonl(Path(args.input))
        reviewer = MaaSReviewer(config)
        reviews = [reviewer.review(item) for item in items]
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                json.dumps(
                    [item.to_dict() for item in reviews],
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n"
            )
        write_trace(args.trace, reviews)
    except (OSError, ValueError) as exc:
        print(f"AI 复核失败: {exc}", file=sys.stderr)
        return 2
    accepted = sum(item.accepted for item in reviews)
    print(f"reviews={len(reviews)} accepted={accepted} trace={args.trace}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
