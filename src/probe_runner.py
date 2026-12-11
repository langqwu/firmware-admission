"""非破坏性负向检查执行器。

只执行可重放的 GET/POST 探测、端口连接、静态扫描和被动 flow 分析。所有结论都
写入 ``outcomes.json``；只有完整执行且产生原始产物的负向探针才能记为 clear。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable, Sequence

from src.config import load_yaml
from src.evidence import collect_evidence
from src.outcomes import OutcomesDocument, ProbeOutcome, write_outcomes
from src.schema import Evidence, EvidenceLevel

__all__ = [
    "DEFAULT_CONFIG_PATH",
    "NegativeProbeConfig",
    "analyze_egress",
    "load_probe_config",
    "run_http_probes",
    "run_probe_suite",
    "run_service_probe",
    "run_static_secret_probe",
]

DEFAULT_CONFIG_PATH = Path("configs/probes/negative.yaml")
_ROOT = Path(__file__).resolve().parents[1]
_MARKER = "ADMISSION_NEGATIVE_PROBE_7F3C"
_STATUS_PRIORITY = {"not_tested": 1, "clear": 2, "found": 3}


class ProbeTransportError(RuntimeError):
    """请求没有完成，不能据此给出 clear。"""


@dataclass(frozen=True)
class NegativeProbeConfig:
    user_agent: str = "FirmwareAdmission-NegativeProbe/1.0"
    timeout_s: float = 5.0
    login_paths: tuple[str, ...] = ("/", "/login", "/login.html")
    digest_auth_paths: tuple[str, ...] = ("/jsonrpc",)
    digest_auth_method: str = "POST"
    digest_auth_body: str = "{}"
    management_paths: tuple[str, ...] = (
        "/",
        "/login",
        "/HNAP1/",
        "/cgi-bin/",
        "/goform/",
        "/setup.cgi",
        "/apply.cgi",
    )
    command_paths: tuple[str, ...] = (
        "/setup.cgi",
        "/apply.cgi",
        "/goform/",
        "/cgi-bin/",
    )
    disclosure_paths: tuple[str, ...] = (
        "/config.xml",
        "/backup.cfg",
        "/device_status",
        "/status.json",
        "/system_status",
    )
    public_path_prefixes: tuple[str, ...] = ("/", "/wizard/")
    default_credentials: tuple[tuple[str, str], ...] = (
        ("admin", ""),
        ("admin", "admin"),
        ("admin", "password"),
        ("root", ""),
        ("root", "root"),
        ("guest", "guest"),
    )
    service_ports: tuple[tuple[str, int], ...] = (("ftp", 21), ("ssh", 22), ("telnet", 23))


@dataclass
class HttpExchange:
    url: str
    method: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    location: str = ""
    content_type: str = ""
    body_length: int = 0
    body_sha256: str = ""
    body_text: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "headers": self.headers,
            "location": self.location,
            "content_type": self.content_type,
            "body_length": self.body_length,
            "body_sha256": self.body_sha256,
            "body_text": self.body_text,
            "error": self.error,
        }


@dataclass(frozen=True)
class ProbeSuiteResult:
    outcomes: list[ProbeOutcome]
    evidence: list[Evidence] = field(default_factory=list)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _LoginFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag.lower() == "form":
            self._current = {
                "action": values.get("action", ""),
                "method": values.get("method", "get").upper(),
                "inputs": [],
                "has_password": False,
            }
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            item = {
                "name": values.get("name", ""),
                "type": values.get("type", "text").lower(),
            }
            self._current["inputs"].append(item)
            if item["type"] == "password":
                self._current["has_password"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def _tuple_pairs(value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list):
        raise ValueError("default_credentials 必须是列表")
    pairs: list[tuple[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("default_credentials 项必须是对象")
        pairs.append((str(item.get("username", "")), str(item.get("password", ""))))
    return tuple(pairs)


def load_probe_config(path: str | Path = DEFAULT_CONFIG_PATH) -> NegativeProbeConfig:
    """从 YAML 读取探针目标和上限；非法类型直接报错。"""
    data = load_yaml(Path(path))

    def strings(name: str, default: Sequence[str]) -> tuple[str, ...]:
        value = data.get(name, list(default))
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"{name} 必须是字符串列表")
        return tuple(value)

    raw_ports = data.get("service_ports", {"ftp": 21, "ssh": 22, "telnet": 23})
    if not isinstance(raw_ports, dict):
        raise ValueError("service_ports 必须是对象")
    ports = tuple((str(name), int(port)) for name, port in raw_ports.items())
    timeout = float(data.get("timeout_s", 5.0))
    return NegativeProbeConfig(
        user_agent=str(data.get("user_agent", "FirmwareAdmission-NegativeProbe/1.0")),
        timeout_s=timeout,
        login_paths=strings("login_paths", NegativeProbeConfig.login_paths),
        digest_auth_paths=strings(
            "digest_auth_paths", NegativeProbeConfig.digest_auth_paths
        ),
        digest_auth_method=str(
            data.get("digest_auth_method", NegativeProbeConfig.digest_auth_method)
        ).upper(),
        digest_auth_body=str(
            data.get("digest_auth_body", NegativeProbeConfig.digest_auth_body)
        ),
        management_paths=strings("management_paths", NegativeProbeConfig.management_paths),
        command_paths=strings("command_paths", NegativeProbeConfig.command_paths),
        disclosure_paths=strings("disclosure_paths", NegativeProbeConfig.disclosure_paths),
        public_path_prefixes=strings(
            "public_path_prefixes", NegativeProbeConfig.public_path_prefixes
        ),
        default_credentials=_tuple_pairs(
            data.get(
                "default_credentials",
                [
                    {"username": "admin", "password": ""},
                    {"username": "admin", "password": "admin"},
                    {"username": "admin", "password": "password"},
                    {"username": "root", "password": ""},
                    {"username": "root", "password": "root"},
                    {"username": "guest", "password": "guest"},
                ],
            )
        ),
        service_ports=ports,
    )


def _request(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout_s: float = 5.0,
    user_agent: str = "FirmwareAdmission-NegativeProbe/1.0",
) -> HttpExchange:
    request_headers = {"User-Agent": user_agent, "Connection": "close"}
    request_headers.update(headers or {})
    request = urllib.request.Request(url, data=body, headers=request_headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    for attempt in range(2):
        try:
            response = opener.open(request, timeout=timeout_s)
            status = response.status
            response_headers = response.headers
            raw = response.read(256_000)
            break
        except urllib.error.HTTPError as exc:
            status = exc.code
            response_headers = exc.headers
            raw = exc.read(256_000)
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 0:
                time.sleep(0.05)
                continue
            raise ProbeTransportError(f"{method} {url} 未完成: {exc}") from None
    text = raw.decode("utf-8", "replace")
    return HttpExchange(
        url=url,
        method=method,
        status=status,
        headers={key.lower(): value for key, value in response_headers.items()},
        location=response_headers.get("Location", ""),
        content_type=response_headers.get("Content-Type", ""),
        body_length=len(raw),
        body_sha256=hashlib.sha256(raw).hexdigest(),
        body_text=text,
    )


def _save_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return path


def _relative_ref(path: Path, base_dir: Path) -> str:
    try:
        return path.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"原始产物必须位于项目目录: {path}") from None


def _response_key(item: HttpExchange) -> tuple[int | None, str, str]:
    return item.status, item.location, item.body_sha256


def _error_like(item: HttpExchange, baseline: HttpExchange) -> bool:
    if item.status in {401, 403, 404}:
        return True
    if _response_key(item) == _response_key(baseline):
        return True
    lowered = item.body_text.lower()
    return any(token in lowered for token in ("not found", "error404", "page not found"))


def _public_path(path: str, prefixes: Sequence[str]) -> bool:
    return path == "/" or any(path.startswith(prefix) for prefix in prefixes if prefix != "/")


def _forms(html: str, page_url: str) -> list[dict[str, Any]]:
    parser = _LoginFormParser()
    parser.feed(html)
    forms: list[dict[str, Any]] = []
    for form in parser.forms:
        if not form["has_password"]:
            continue
        item = dict(form)
        item["action"] = urllib.parse.urljoin(page_url, form["action"] or page_url)
        forms.append(item)
    return forms


def _credential_fields(form: dict[str, Any]) -> tuple[str, str] | None:
    password = next(
        (item["name"] for item in form["inputs"] if item["type"] == "password" and item["name"]),
        "",
    )
    user = next(
        (
            item["name"]
            for item in form["inputs"]
            if item["name"] and item["type"] in {"text", "email"}
        ),
        "",
    )
    return (user, password) if user and password else None


def _collect_login_forms(
    base_url: str, config: NegativeProbeConfig
) -> tuple[list[dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    attempts: list[dict[str, Any]] = []
    forms: list[tuple[str, dict[str, Any]]] = []
    for path in config.login_paths:
        page_url = urllib.parse.urljoin(base_url, path)
        page = _request(
            page_url,
            timeout_s=config.timeout_s,
            user_agent=config.user_agent,
        )
        attempts.append(page.to_dict())
        forms.extend((page_url, form) for form in _forms(page.body_text, page_url))
    return attempts, forms


def _credential_rejected(response: HttpExchange) -> bool:
    lowered = response.body_text.lower()
    return (
        response.status in {401, 403, 404}
        or (response.status or 0) >= 500
        or 'type="password"' in lowered
        or "type='password'" in lowered
        or any(
            token in response.location.lower()
            for token in ("login", "error", "fail")
        )
    )


def _find_default_credential(
    forms: Sequence[tuple[str, dict[str, Any]]],
    config: NegativeProbeConfig,
    attempts: list[dict[str, Any]],
    evidence_ref: str,
) -> list[Evidence]:
    for _page_url, form in forms:
        fields = _credential_fields(form)
        if fields is None:
            continue
        user_field, pass_field = fields
        for username, password in config.default_credentials:
            data = urllib.parse.urlencode(
                {user_field: username, pass_field: password}
            ).encode()
            response = _request(
                form["action"],
                method=form["method"],
                body=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout_s=config.timeout_s,
                user_agent=config.user_agent,
            )
            attempts.append(response.to_dict())
            if _credential_rejected(response):
                continue
            return [
                Evidence(
                    id="E-PROBE-CRED_DEFAULT_ADMIN_WEB-001",
                    firmware_id="runtime",
                    check_code="CRED_DEFAULT_ADMIN_WEB",
                    level=EvidenceLevel.E1,
                    confidence=0.9,
                    raw_ref=f"{evidence_ref}#form={form['action']}",
                    detail=f"默认凭据 {username}:{password or '<empty>'} 获得非登录响应",
                )
            ]
    return []


def _digest_challenge(exchange: HttpExchange) -> dict[str, str] | None:
    value = (
        exchange.headers.get("anweb-authenticate")
        or exchange.headers.get("www-authenticate")
        or ""
    )
    if not value.lower().startswith("digest "):
        return None
    params = {
        key.lower(): item
        for key, item in re.findall(r'(\w+)\s*=\s*"?([^",\s]+)"?', value)
    }
    if not params.get("realm") or not params.get("nonce"):
        return None
    return params


def _digest_request(
    url: str,
    *,
    method: str,
    body: bytes | None,
    username: str,
    password: str,
    timeout_s: float,
    user_agent: str,
) -> tuple[list[HttpExchange], bool]:
    first = _request(
        url,
        method=method,
        body=body,
        headers={"Content-Type": "application/json"} if body is not None else None,
        timeout_s=timeout_s,
        user_agent=user_agent,
    )
    challenge = _digest_challenge(first)
    if challenge is None:
        return [first], False

    realm = challenge["realm"]
    nonce = challenge["nonce"]
    qop = challenge.get("qop", "auth").split(",")[0].strip() or "auth"
    uri = urllib.parse.urlsplit(url)
    digest_uri = uri.path or "/"
    if uri.query:
        digest_uri += f"?{uri.query}"
    nc = "00000001"
    cnonce = "firmware-admission"
    ha1 = hashlib.md5(
        f"{username}:{realm}:{password}".encode("utf-8"), usedforsecurity=False
    ).hexdigest()
    ha2 = hashlib.md5(
        f"{method}:{digest_uri}".encode("utf-8"), usedforsecurity=False
    ).hexdigest()
    response = hashlib.md5(
        f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode("utf-8"),
        usedforsecurity=False,
    ).hexdigest()
    authorization = (
        f'Digest username="{username}", realm="{realm}", nonce="{nonce}", '
        f'uri="{digest_uri}", response="{response}", qop={qop}, '
        f'nc={nc}, cnonce="{cnonce}"'
    )
    headers = {
        "Authorization": authorization,
        "anweb-repeat-request": "true",
    }
    cookie = first.headers.get("set-cookie", "")
    if cookie.lower().startswith("device-session-id="):
        headers["Cookie"] = cookie.split(";", 1)[0].strip()
    second = _request(
        url,
        method=method,
        body=body,
        headers={
            **headers,
            **({"Content-Type": "application/json"} if body is not None else {}),
        },
        timeout_s=timeout_s,
        user_agent=user_agent,
    )
    return [first, second], True


def _probe_web_credentials(
    base_url: str,
    config: NegativeProbeConfig,
    artifact: Path,
    base_dir: Path,
    command: str,
) -> tuple[ProbeOutcome, list[Evidence]]:
    attempts: list[dict[str, Any]] = []
    try:
        attempts, forms = _collect_login_forms(base_url, config)
    except ProbeTransportError as exc:
        _save_json(artifact, {"attempts": attempts, "error": str(exc)})
        return ProbeOutcome("CRED_DEFAULT_ADMIN_WEB", "not_tested", reason=str(exc)), []

    ref = _relative_ref(_save_json(artifact, {"attempts": attempts, "forms": len(forms)}), base_dir)
    try:
        findings = _find_default_credential(forms, config, attempts, ref)
    except ProbeTransportError as exc:
        _save_json(artifact, {"attempts": attempts, "forms": len(forms), "error": str(exc)})
        return ProbeOutcome("CRED_DEFAULT_ADMIN_WEB", "not_tested", reason=str(exc)), []
    challenged_digest = False
    try:
        for path in config.digest_auth_paths:
            url = urllib.parse.urljoin(base_url, path)
            body = (
                config.digest_auth_body.encode("utf-8")
                if config.digest_auth_method not in {"GET", "HEAD"}
                else None
            )
            for username, password in config.default_credentials:
                exchanges, challenged = _digest_request(
                    url,
                    method=config.digest_auth_method,
                    body=body,
                    username=username,
                    password=password,
                    timeout_s=config.timeout_s,
                    user_agent=config.user_agent,
                )
                attempts.extend(item.to_dict() for item in exchanges)
                challenged_digest = challenged_digest or challenged
                if not challenged or len(exchanges) < 2:
                    continue
                response = exchanges[-1]
                if response.status is not None and 200 <= response.status < 400:
                    findings.append(
                        Evidence(
                            id="E-PROBE-CRED_DEFAULT_ADMIN_WEB-001",
                            firmware_id="runtime",
                            check_code="CRED_DEFAULT_ADMIN_WEB",
                            level=EvidenceLevel.E1,
                            confidence=0.95,
                            raw_ref=f"{ref}#digest={path}",
                            detail=(
                                f"默认凭据 {username}:{password or '<empty>'} "
                                f"通过 Digest 获得 HTTP {response.status}"
                            ),
                        )
                    )
                    break
            if findings:
                break
    except ProbeTransportError as exc:
        _save_json(
            artifact,
            {
                "attempts": attempts,
                "forms": len(forms),
                "digest_challenged": challenged_digest,
                "error": str(exc),
            },
        )
        return ProbeOutcome("CRED_DEFAULT_ADMIN_WEB", "not_tested", reason=str(exc)), []

    _save_json(
        artifact,
        {
            "attempts": attempts,
            "forms": len(forms),
            "digest_challenged": challenged_digest,
        },
    )
    if not forms and not challenged_digest:
        reason = (
            f"完成 {len(attempts)} 个入口探测，但未发现口令表单或 Digest challenge；"
            "不能把“未出现认证入口”记为默认口令 clear"
        )
        return ProbeOutcome("CRED_DEFAULT_ADMIN_WEB", "not_tested", reason=reason), []
    if findings:
        return (
            ProbeOutcome(
                "CRED_DEFAULT_ADMIN_WEB",
                "found",
                probe="default-web-credentials",
                command=command,
                raw_ref=ref,
                observed="口令表单或 Digest 接口接受了至少一组默认凭据",
            ),
            findings,
        )
    observed = (
        f"完成 {len(config.login_paths)} 个入口探测、{len(forms)} 个口令表单、"
        f"{len(config.digest_auth_paths) if challenged_digest else 0} 个 Digest 挑战和 "
        f"{len(attempts)} 次请求；默认凭据均被拒绝"
    )
    return (
        ProbeOutcome(
            "CRED_DEFAULT_ADMIN_WEB",
            "clear",
            probe="default-web-credentials",
            command=command,
            raw_ref=ref,
            observed=observed,
        ),
        [],
    )


def _scan_management_paths(
    base_url: str,
    config: NegativeProbeConfig,
    evidence_ref: str,
    attempts: list[dict[str, Any]],
) -> list[Evidence]:
    baseline = _request(
        urllib.parse.urljoin(base_url, "/__admission_missing_7f3c__"),
        timeout_s=config.timeout_s,
        user_agent=config.user_agent,
    )
    attempts.append(baseline.to_dict())
    findings: list[Evidence] = []
    for path in config.management_paths:
        if _public_path(path, config.public_path_prefixes):
            continue
        item = _request(
            urllib.parse.urljoin(base_url, path),
            timeout_s=config.timeout_s,
            user_agent=config.user_agent,
        )
        attempts.append(item.to_dict())
        if (
            item.status is not None
            and 200 <= item.status < 300
            and not _error_like(item, baseline)
            and any(
                token in item.body_text.lower()
                for token in ("<form", "password", "device", "status", "admin", "config")
            )
        ):
            findings.append(
                Evidence(
                    id="E-PROBE-UNAUTH_MGMT_ENDPOINT-001",
                    firmware_id="runtime",
                    check_code="UNAUTH_MGMT_ENDPOINT",
                    level=EvidenceLevel.E2,
                    confidence=0.7,
                    raw_ref=evidence_ref,
                    detail=f"未认证 GET {path} 返回管理面内容",
                )
            )
    return findings


def _probe_management(
    base_url: str,
    config: NegativeProbeConfig,
    artifact: Path,
    base_dir: Path,
    command: str,
) -> tuple[ProbeOutcome, list[Evidence]]:
    attempts: list[dict[str, Any]] = []
    try:
        findings = _scan_management_paths(
            base_url,
            config,
            _relative_ref(artifact, base_dir),
            attempts,
        )
    except ProbeTransportError as exc:
        _save_json(artifact, {"attempts": attempts, "error": str(exc)})
        return ProbeOutcome("UNAUTH_MGMT_ENDPOINT", "not_tested", reason=str(exc)), []

    ref = _relative_ref(_save_json(artifact, {"attempts": attempts}), base_dir)
    if findings:
        return (
            ProbeOutcome(
                "UNAUTH_MGMT_ENDPOINT",
                "found",
                probe="unauth-management-paths",
                command=command,
                raw_ref=ref,
                observed="至少一个候选管理接口无需认证返回内容",
            ),
            findings,
        )
    return (
        ProbeOutcome(
            "UNAUTH_MGMT_ENDPOINT",
            "clear",
            probe="unauth-management-paths",
            command=command,
            raw_ref=ref,
            observed=f"完成 {len(attempts) - 1} 个候选接口负向请求，均拒绝或匹配统一错误模板",
        ),
        [],
    )


def _probe_command_injection(
    base_url: str,
    config: NegativeProbeConfig,
    artifact: Path,
    base_dir: Path,
    command: str,
) -> tuple[ProbeOutcome, list[Evidence]]:
    attempts: list[dict[str, Any]] = []
    hit = False
    try:
        for path in config.command_paths:
            url = urllib.parse.urljoin(
                base_url, f"{path}?diag=1%3Bprintf%20{_MARKER}"
            )
            item = _request(
                url,
                timeout_s=config.timeout_s,
                user_agent=config.user_agent,
            )
            attempts.append(item.to_dict())
            hit = hit or _MARKER in item.body_text
    except ProbeTransportError as exc:
        _save_json(artifact, {"attempts": attempts, "error": str(exc)})
        return ProbeOutcome("UNAUTH_COMMAND_EXEC", "not_tested", reason=str(exc)), []

    ref = _relative_ref(_save_json(artifact, {"attempts": attempts, "marker": _MARKER}), base_dir)
    evidence: list[Evidence] = []
    if hit:
        evidence.append(
            Evidence(
                id="E-PROBE-UNAUTH_COMMAND_EXEC-001",
                firmware_id="runtime",
                check_code="UNAUTH_COMMAND_EXEC",
                level=EvidenceLevel.E1,
                confidence=0.9,
                raw_ref=ref,
                detail=f"候选诊断接口回显探针标记 {_MARKER}",
            )
        )
    return (
        ProbeOutcome(
            "UNAUTH_COMMAND_EXEC",
            "found" if hit else "clear",
            probe="non-destructive-command-injection",
            command=command,
            raw_ref=ref,
            observed=(
                f"探针标记 {_MARKER} 被回显"
                if hit
                else f"完成 {len(attempts)} 个非破坏性注入请求，未回显探针标记"
            ),
        ),
        evidence,
    )


def _sensitive_disclosure(text: str) -> bool:
    lowered = text.lower()
    patterns = (
        r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b",
        r"begin (?:rsa |ec )?private key",
        r"<\s*(?:password|passwd|secret)\b",
        r'"password"\s*:',
        r'"serial(?:number)?"\s*:',
    )
    return any(re.search(pattern, lowered, re.MULTILINE) for pattern in patterns)


def _probe_info_disclosure(
    base_url: str,
    config: NegativeProbeConfig,
    artifact: Path,
    base_dir: Path,
    command: str,
) -> tuple[ProbeOutcome, list[Evidence]]:
    attempts: list[dict[str, Any]] = []
    findings: list[Evidence] = []
    try:
        baseline = _request(
            urllib.parse.urljoin(base_url, "/__admission_missing_7f3c__"),
            timeout_s=config.timeout_s,
            user_agent=config.user_agent,
        )
        attempts.append(baseline.to_dict())
        for path in config.disclosure_paths:
            item = _request(
                urllib.parse.urljoin(base_url, path),
                timeout_s=config.timeout_s,
                user_agent=config.user_agent,
            )
            attempts.append(item.to_dict())
            if (
                item.status is not None
                and 200 <= item.status < 300
                and not _error_like(item, baseline)
                and _sensitive_disclosure(item.body_text)
            ):
                findings.append(
                    Evidence(
                        id="E-PROBE-UNAUTH_INFO_DISCLOSURE-001",
                        firmware_id="runtime",
                        check_code="UNAUTH_INFO_DISCLOSURE",
                        level=EvidenceLevel.E2,
                        confidence=0.7,
                        raw_ref=_relative_ref(artifact, base_dir),
                        detail=f"未认证 GET {path} 返回敏感设备字段",
                    )
                )
    except ProbeTransportError as exc:
        _save_json(artifact, {"attempts": attempts, "error": str(exc)})
        return ProbeOutcome("UNAUTH_INFO_DISCLOSURE", "not_tested", reason=str(exc)), []

    ref = _relative_ref(_save_json(artifact, {"attempts": attempts}), base_dir)
    return (
        ProbeOutcome(
            "UNAUTH_INFO_DISCLOSURE",
            "found" if findings else "clear",
            probe="unauth-sensitive-paths",
            command=command,
            raw_ref=ref,
            observed=(
                "至少一个候选路径返回敏感设备字段"
                if findings
                else f"完成 {len(attempts) - 1} 个候选敏感路径探测，未发现可读敏感字段"
            ),
        ),
        findings,
    )


def run_http_probes(
    base_url: str,
    config: NegativeProbeConfig,
    out_dir: Path,
    *,
    base_dir: Path = _ROOT,
    command: str,
) -> ProbeSuiteResult:
    """执行四类 HTTP 负向探针，返回严格 outcomes 与阳性证据。"""
    if not base_url.startswith(("http://", "https://")):
        raise ValueError("base_url 必须以 http:// 或 https:// 开头")
    probe_dir = Path(out_dir) / "raw" / "http"
    outcomes: list[ProbeOutcome] = []
    evidence: list[Evidence] = []
    for func, name in (
        (_probe_web_credentials, "credentials.json"),
        (_probe_management, "management.json"),
        (_probe_command_injection, "command-injection.json"),
        (_probe_info_disclosure, "info-disclosure.json"),
    ):
        item, found = func(
            base_url,
            config,
            probe_dir / name,
            base_dir,
            command,
        )
        outcomes.append(item)
        evidence.extend(found)
    return ProbeSuiteResult(outcomes, evidence)


def run_service_probe(
    host: str,
    config: NegativeProbeConfig,
    artifact: Path,
    *,
    base_dir: Path = _ROOT,
    command: str,
) -> ProbeOutcome:
    """检查 FTP/SSH/Telnet；只有全部明确拒绝连接才 clear。"""
    attempts: list[dict[str, Any]] = []
    uncertain = False
    for name, port in config.service_ports:
        try:
            with socket.create_connection((host, port), timeout=config.timeout_s):
                state = "open"
                uncertain = True
        except ConnectionRefusedError:
            state = "closed"
        except (socket.timeout, TimeoutError):
            state = "timeout"
            uncertain = True
        except OSError as exc:
            state = f"error:{exc}"
            uncertain = True
        attempts.append({"service": name, "port": port, "state": state})
    ref = _relative_ref(_save_json(artifact, {"target": host, "attempts": attempts}), base_dir)
    if uncertain:
        return ProbeOutcome(
            "CRED_DEFAULT_SERVICE_LOGIN",
            "not_tested",
            reason=f"至少一个服务端口未明确关闭或需要凭据验证: {ref}",
        )
    return ProbeOutcome(
        "CRED_DEFAULT_SERVICE_LOGIN",
        "clear",
        probe="service-ports-closed",
        command=command,
        raw_ref=ref,
        observed=f"{len(attempts)} 个服务端口均明确拒绝连接",
    )


def run_static_secret_probe(
    rootfs: Path,
    firmware_id: str,
    artifact: Path,
    *,
    base_dir: Path = _ROOT,
    command: str,
) -> ProbeSuiteResult:
    """对完整 rootfs 运行静态扫描；同时保留硬编码云端点阳性候选。"""
    evidence = collect_evidence(rootfs, firmware_id)
    secret_findings = [
        item for item in evidence if item.check_code == "CRED_HARDCODED_SECRET"
    ]
    cloud_findings = [
        item for item in evidence if item.check_code == "EGRESS_FIXED_CLOUD_ENDPOINT"
    ]
    payload = {
        "rootfs": str(rootfs),
        "firmware_id": firmware_id,
        "evidence_total": len(evidence),
        "hardcoded_secret_findings": [item.__dict__ for item in secret_findings],
        "fixed_cloud_endpoint_findings": [item.__dict__ for item in cloud_findings],
    }
    ref = _relative_ref(_save_json(artifact, payload), base_dir)
    outcomes = [ProbeOutcome(
        "CRED_HARDCODED_SECRET",
        "found" if secret_findings else "clear",
        probe="rootfs-hardcoded-secret-scan",
        command=command,
        raw_ref=ref,
        observed=(
            f"扫描 rootfs 后产出 {len(evidence)} 条 E3，"
            f"其中硬编码密钥 {len(secret_findings)} 条"
        ),
    )]
    if cloud_findings:
        outcomes.append(
            ProbeOutcome(
                "EGRESS_FIXED_CLOUD_ENDPOINT",
                "found",
                probe="rootfs-fixed-cloud-endpoint-scan",
                command=command,
                raw_ref=ref,
                observed=f"静态发现 {len(cloud_findings)} 条硬编码云平台地址",
            )
        )
    return ProbeSuiteResult(outcomes, [*secret_findings, *cloud_findings])


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            value = json.loads(line)
            if isinstance(value, dict):
                items.append(value)
    return items


def _flow_host(flow: dict[str, Any]) -> str:
    return str(flow.get("tls_sni") or flow.get("http_host") or flow.get("domain") or "")


def _egress_summary(
    flows_path: Path,
    capture_meta_path: Path,
    allowed_hosts: Iterable[str],
    *,
    base_dir: Path,
) -> dict[str, Any]:
    meta = json.loads(capture_meta_path.read_text(encoding="utf-8"))
    artifact_fields = ("bridge_summary", "capture_artifact", "capture_text_artifact")
    artifacts_exist = all(
        isinstance(meta.get(field), str)
        and str(meta[field]).strip()
        and not Path(str(meta[field])).is_absolute()
        and (base_dir / str(meta[field])).is_file()
        and (base_dir / str(meta[field])).stat().st_size > 0
        for field in artifact_fields
    ) if isinstance(meta, dict) else False
    healthy = (
        isinstance(meta, dict)
        and meta.get("wan_attached") is True
        and meta.get("capture_health") == "ok"
        and isinstance(meta.get("duration_s"), (int, float))
        and float(meta["duration_s"]) > 0
        and isinstance(meta.get("packet_count"), int)
        and meta["packet_count"] > 0
        and isinstance(meta.get("frames_from_device"), int)
        and meta["frames_from_device"] > 0
        and isinstance(meta.get("frames_to_device"), int)
        and meta["frames_to_device"] > 0
        and isinstance(meta.get("device_mac_counts"), dict)
        and bool(meta["device_mac_counts"])
        and artifacts_exist
    )
    flows = _load_jsonl(flows_path)
    hosts = sorted({_flow_host(flow) for flow in flows if _flow_host(flow)})
    host_endpoints: dict[str, dict[str, Any]] = {}
    for flow in flows:
        host = _flow_host(flow)
        if host and host not in host_endpoints:
            host_endpoints[host] = {
                "port": int(flow.get("dport", 0)),
                "proto": str(flow.get("proto", "")),
            }
    http_flows = [
        flow
        for flow in flows
        if flow.get("http_method") or int(flow.get("dport", 0)) == 80
    ]
    allowed = set(allowed_hosts)
    unregistered = [host for host in hosts if host not in allowed]
    return {
        "capture_meta": meta,
        "healthy": healthy,
        "flows": len(flows),
        "hosts": hosts,
        "host_endpoints": host_endpoints,
        "allowed_hosts": sorted(allowed),
        "unregistered_hosts": unregistered,
        "plaintext_flows": len(http_flows),
    }


def _egress_outcomes(summary: dict[str, Any], ref: str, command: str) -> list[ProbeOutcome]:
    return [
        ProbeOutcome(
            "EGRESS_FIXED_CLOUD_ENDPOINT",
            "clear",
            probe="controlled-wan-capture",
            command=command,
            raw_ref=ref,
            observed=(
                f"WAN 采集 {summary['capture_meta']['duration_s']} 秒，"
                f"观察到设备发帧 {summary['capture_meta']['frames_from_device']}、"
                f"回帧 {summary['capture_meta']['frames_to_device']}，"
                f"{len(summary['hosts'])} 个归属域名"
            ),
        ),
        ProbeOutcome(
            "EGRESS_PLAINTEXT_CHANNEL",
            "found" if summary["plaintext_flows"] else "clear",
            probe="controlled-wan-capture-plaintext",
            command=command,
            raw_ref=ref,
            observed=f"观察到 {summary['plaintext_flows']} 条 HTTP/80 外联 flow",
        ),
        ProbeOutcome(
            "EGRESS_UNREGISTERED_THIRD_PARTY",
            "found" if summary["unregistered_hosts"] else "clear",
            probe="controlled-wan-capture-allowlist",
            command=command,
            raw_ref=ref,
            observed=(
                f"未登记域名 {len(summary['unregistered_hosts'])} 个: "
                f"{', '.join(summary['unregistered_hosts']) or '无'}"
            ),
        ),
    ]


def _egress_evidence(
    outcomes: Sequence[ProbeOutcome],
    ref: str,
    summary: Mapping[str, Any],
) -> list[Evidence]:
    evidence: list[Evidence] = []
    for outcome in outcomes:
        if outcome.status != "found":
            continue
        if outcome.check_code == "EGRESS_UNREGISTERED_THIRD_PARTY":
            for host in summary["unregistered_hosts"]:
                endpoint = summary["host_endpoints"].get(host, {})
                port = int(endpoint.get("port", 0))
                proto = str(endpoint.get("proto", "tcp"))
                scheme = "https" if port == 443 else "http" if port == 80 else proto
                evidence.append(
                    Evidence(
                        id=f"E-PROBE-{outcome.check_code}-{len(evidence) + 1:03d}",
                        firmware_id="runtime",
                        check_code=outcome.check_code,
                        level=EvidenceLevel.E2,
                        confidence=0.7,
                        raw_ref=ref,
                        detail=(
                            f"host={host} {scheme}://{host}:{port} "
                            "在受控 WAN 中出现未登记外联"
                        ),
                    )
                )
            continue
        evidence.append(
            Evidence(
                id=f"E-PROBE-{outcome.check_code}-001",
                firmware_id="runtime",
                check_code=outcome.check_code,
                level=EvidenceLevel.E2,
                confidence=0.7,
                raw_ref=ref,
                detail=outcome.observed,
            )
        )
    return evidence


def analyze_egress(
    flows_path: Path,
    capture_meta_path: Path,
    artifact: Path,
    *,
    allowed_hosts: Iterable[str],
    base_dir: Path = _ROOT,
    command: str,
) -> ProbeSuiteResult:
    """分析受控 WAN 采集；采集健康门禁不通过时三项均为 not_tested。"""
    summary = _egress_summary(
        flows_path,
        capture_meta_path,
        allowed_hosts,
        base_dir=base_dir,
    )
    ref = _relative_ref(_save_json(artifact, summary), base_dir)
    if not summary["healthy"]:
        reason = f"受控 WAN 采集门禁未通过: {capture_meta_path.as_posix()}"
        return ProbeSuiteResult(
            [
                ProbeOutcome(code, "not_tested", reason=reason)
                for code in (
                    "EGRESS_FIXED_CLOUD_ENDPOINT",
                    "EGRESS_PLAINTEXT_CHANNEL",
                    "EGRESS_UNREGISTERED_THIRD_PARTY",
                )
            ]
        )
    outcomes = _egress_outcomes(summary, ref, command)
    evidence = _egress_evidence(outcomes, ref, summary)
    return ProbeSuiteResult(outcomes, evidence)


def _not_tested(codes: Iterable[str], reason: str) -> list[ProbeOutcome]:
    return [ProbeOutcome(code, "not_tested", reason=reason) for code in codes]


def _merge_outcomes(items: Iterable[ProbeOutcome]) -> list[ProbeOutcome]:
    unique: dict[str, ProbeOutcome] = {}
    for item in items:
        current = unique.get(item.check_code)
        if current is None or _STATUS_PRIORITY[item.status] > _STATUS_PRIORITY[current.status]:
            unique[item.check_code] = item
    return [unique[code] for code in sorted(unique)]


def _http_section(
    base_url: str | None,
    config: NegativeProbeConfig,
    out: Path,
    base_dir: Path,
    command: str,
) -> ProbeSuiteResult:
    if not base_url:
        return ProbeSuiteResult(
            _not_tested(
                (
                    "CRED_DEFAULT_ADMIN_WEB",
                    "UNAUTH_MGMT_ENDPOINT",
                    "UNAUTH_COMMAND_EXEC",
                    "UNAUTH_INFO_DISCLOSURE",
                ),
                "未提供 --base-url",
            )
        )
    return run_http_probes(
        base_url,
        config,
        out,
        base_dir=base_dir,
        command=command,
    )


def _service_section(
    host: str | None,
    config: NegativeProbeConfig,
    out: Path,
    base_dir: Path,
    command: str,
) -> ProbeSuiteResult:
    if not host:
        return ProbeSuiteResult(
            _not_tested(("CRED_DEFAULT_SERVICE_LOGIN",), "未提供目标主机")
        )
    return ProbeSuiteResult(
        [
            run_service_probe(
                host,
                config,
                out / "raw" / "services.json",
                base_dir=base_dir,
                command=command,
            )
        ]
    )


def _static_section(
    rootfs: Path | None,
    firmware_id: str,
    out: Path,
    base_dir: Path,
    command: str,
) -> ProbeSuiteResult:
    if not rootfs:
        return ProbeSuiteResult(
            _not_tested(("CRED_HARDCODED_SECRET",), "未提供 --rootfs")
        )
    return run_static_secret_probe(
        rootfs,
        firmware_id,
        out / "raw" / "static-secrets.json",
        base_dir=base_dir,
        command=command,
    )


def _egress_section(
    flows_path: Path | None,
    capture_meta_path: Path | None,
    allowed_hosts: Iterable[str],
    out: Path,
    base_dir: Path,
    command: str,
) -> ProbeSuiteResult:
    egress_codes = (
        "EGRESS_FIXED_CLOUD_ENDPOINT",
        "EGRESS_PLAINTEXT_CHANNEL",
        "EGRESS_UNREGISTERED_THIRD_PARTY",
    )
    if not (flows_path and capture_meta_path):
        return ProbeSuiteResult(
            _not_tested(egress_codes, "未提供受控 WAN 的 flows 与采集元数据")
        )
    return analyze_egress(
        flows_path,
        capture_meta_path,
        out / "raw" / "egress.json",
        allowed_hosts=allowed_hosts,
        base_dir=base_dir,
        command=command,
    )


def run_probe_suite(
    *,
    firmware_id: str,
    run_id: str,
    generated_at: str,
    out_dir: Path,
    config: NegativeProbeConfig,
    base_url: str | None = None,
    target_host: str | None = None,
    rootfs: Path | None = None,
    flows_path: Path | None = None,
    capture_meta_path: Path | None = None,
    allowed_hosts: Iterable[str] = (),
    base_dir: Path = _ROOT,
) -> ProbeSuiteResult:
    """执行可用探针并补齐未执行项；任何缺输入都只能得到 not_tested。"""
    out = Path(out_dir)
    command = (
        f"python -m src.probe_runner all --firmware-id {firmware_id} "
        f"--run-id {run_id} --out-dir {out.as_posix()}"
    )
    host = target_host or (urllib.parse.urlsplit(base_url).hostname if base_url else None)
    sections = [
        _http_section(base_url, config, out, base_dir, command),
        _service_section(host, config, out, base_dir, command),
        _static_section(rootfs, firmware_id, out, base_dir, command),
        _egress_section(
            flows_path,
            capture_meta_path,
            allowed_hosts,
            out,
            base_dir,
            command,
        ),
    ]
    outcomes = [item for section in sections for item in section.outcomes]
    evidence = [item for section in sections for item in section.evidence]
    return ProbeSuiteResult(_merge_outcomes(outcomes), evidence)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="负向检查执行器")
    sub = parser.add_subparsers(dest="command", required=True)
    item = sub.add_parser("all", help="执行可用探针并写 outcomes")
    item.add_argument("--firmware-id", required=True)
    item.add_argument("--run-id", required=True)
    item.add_argument("--generated-at", default=None)
    item.add_argument("--out-dir", required=True)
    item.add_argument("--base-url", default=None)
    item.add_argument("--target-host", default=None)
    item.add_argument("--rootfs", default=None)
    item.add_argument("--flows", default=None)
    item.add_argument("--capture-meta", default=None)
    item.add_argument("--allowed-host", action="append", default=[])
    item.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    item.add_argument("--base-dir", default=str(_ROOT))
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    generated_at = args.generated_at or datetime.now(timezone.utc).isoformat()
    out_dir = Path(args.out_dir)
    try:
        result = run_probe_suite(
            firmware_id=args.firmware_id,
            run_id=args.run_id,
            generated_at=generated_at,
            out_dir=out_dir,
            config=load_probe_config(args.config),
            base_url=args.base_url,
            target_host=args.target_host,
            rootfs=Path(args.rootfs) if args.rootfs else None,
            flows_path=Path(args.flows) if args.flows else None,
            capture_meta_path=Path(args.capture_meta) if args.capture_meta else None,
            allowed_hosts=args.allowed_host,
            base_dir=Path(args.base_dir),
        )
        document = OutcomesDocument(
            firmware_id=args.firmware_id,
            run_id=args.run_id,
            generated_at=generated_at,
            checks={item.check_code: item for item in result.outcomes},
        )
        write_outcomes(out_dir / "outcomes.json", document)
        evidence_path = out_dir / "evidence.json"
        with evidence_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(
                json.dumps(
                    {
                        "firmware_id": args.firmware_id,
                        "evidence": [item.__dict__ for item in result.evidence],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n"
            )
    except (OSError, ValueError, KeyError) as exc:
        print(f"负向检查失败: {exc}", file=sys.stderr)
        return 2
    counts = {
        status: sum(item.status == status for item in result.outcomes)
        for status in ("clear", "found", "not_tested")
    }
    print(f"outcomes={out_dir / 'outcomes.json'}")
    print(
        f"clear={counts['clear']} found={counts['found']} "
        f"not_tested={counts['not_tested']} evidence={len(result.evidence)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
