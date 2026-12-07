"""T3 查询：构造 5 台固件，验证三档命中、出处与动作。"""

from __future__ import annotations

from src.family import index as idx_mod
from src.family import query as q


def _fw(fid: str, family: str, files=None, certs=None, endpoints=None,
        creds=None, sdk=None) -> dict:
    return {
        "firmware_id": fid,
        "vendor": "V",
        "family": family,
        "model": f"{family}-1",
        "version": "1.0",
        "sha256": f"fw-{fid}",
        "files": [{"path": p, "sha256": s, "size": 1024} for p, s in (files or [])],
        "certs": [{"spki_sha256": s, "path": p} for p, s in (certs or [])],
        "endpoints": endpoints or [],
        "cred_templates": creds if creds is not None else ["admin:empty"],
        "sdk_tokens": sdk or ["busybox 1.19"],
    }


FWS = [
    _fw("A", "DCS", files=[("usr/sbin/httpd", "h1"), ("usr/sbin/eventd", "h2")],
        certs=[("etc/cert.pem", "s1")],
        endpoints=["a.example.com", "b.example.com"], creds=["admin:empty"]),
    _fw("B", "DCS", files=[("usr/sbin/httpd", "h1"), ("usr/sbin/eventd", "h2")],
        endpoints=["x.only.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("C", "DIR", certs=[("etc/cert.pem", "s1")], endpoints=["y.only.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("D", "TEW", endpoints=["a.example.com", "b.example.com", "c.example.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("E", "Vigor", endpoints=["z.only.com"], creds=["root:set"], sdk=["busybox 1.19"]),
]
INDEX = idx_mod.build_index(FWS)
EVIDENCE = [
    {"id": "E-A-1", "check_code": "UNAUTH_MGMT_ENDPOINT",
     "raw_ref": "usr/sbin/httpd@0x22690", "level": "E3", "confidence": 0.3},
    {"id": "E-A-3", "check_code": "UNAUTH_INFO_DISCLOSURE",
     "raw_ref": "usr/sbin/eventd:12", "level": "E3", "confidence": 0.3},
]
ONE_EVIDENCE = EVIDENCE[:1]


def test_levels_and_provenance() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX)
    got = {r["firmware_id"]: r for r in out["results"]}
    assert got["B"]["level"] == "confirmed"
    assert got["B"]["shared"][0]["path"] == "usr/sbin/httpd"
    assert "E-A-1" in got["B"]["evidence_refs"]
    assert got["C"]["level"] == "likely"
    assert got["D"]["level"] == "likely"
    assert "E" not in got  # SDK 令牌不单独出结论


def test_self_excluded_and_actions_mapped() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX)
    assert all(r["firmware_id"] != "A" for r in out["results"])
    by_level = {r["level"]: r["action"] for r in out["results"]}
    assert by_level["confirmed"] == "block"
    assert by_level["likely"] == "monitor"
    assert out["summary"] == {"confirmed": 1, "likely": 2, "possible": 0}


def test_single_shared_file_is_only_possible() -> None:
    fws = [_fw("P1", "FamX", files=[("bin/a", "only-one")], creds=["u1:empty"]),
           _fw("P2", "FamX", files=[("bin/a", "only-one")], creds=["u2:empty"])]
    idx = idx_mod.build_index(fws)
    out = q.impact(fws[0], [], idx)
    assert out["results"][0]["level"] == "possible"


def test_single_shared_file_is_only_possible() -> None:
    fws = [_fw("P1", "FamX", files=[("bin/a", "only-one")], creds=["u1:empty"]),
           _fw("P2", "FamX", files=[("bin/a", "only-one")], creds=["u2:empty"])]
    idx = idx_mod.build_index(fws)
    out = q.impact(fws[0], [], idx)
    assert out["results"][0]["level"] == "possible"


def test_top_limit_applied() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX, top=1)
    assert len(out["results"]) == 1
    assert out["results"][0]["level"] == "confirmed"


def test_raw_ref_parsing() -> None:
    assert q.path_from_raw_ref("etc/httpd.ini:2") == "etc/httpd.ini"
    assert q.path_from_raw_ref("/usr/sbin/eventd@0x22690") == "usr/sbin/eventd"


def test_raw_ref_only_affects_provenance() -> None:
    """raw_ref 指错路径不影响指纹匹配，只影响出处标注。"""
    ev = [{"id": "E-A-2", "check_code": "UNAUTH_MGMT_ENDPOINT",
           "raw_ref": "missing/binary@0x10"}]
    out = q.impact(FWS[0], ev, INDEX)
    best = out["results"][0]
    assert best["firmware_id"] == "B" and best["level"] == "confirmed"
    assert best["evidence_refs"] == []


def test_cert_identity_matches_without_shared_files() -> None:
    """证书主体相同、公钥与文件都不同 → 很可能（这一档的实际用途）。"""
    fws = [
        _fw("Q1", "DIR", certs=[("etc/ca.pem", "spki-a")], creds=["u1:empty"]),
        _fw("Q2", "DIR", certs=[("etc/ca.pem", "spki-b")], creds=["u2:empty"]),
    ]
    for fw in fws:
        fw["certs"][0].update(subject="CN = dlink-router", issuer="CN = dlink-router")
    idx = idx_mod.build_index(fws)
    out = q.impact(fws[0], [], idx)
    assert out["results"][0]["level"] == "likely"
    assert out["results"][0]["shared"][0]["type"] == "cert_id"


def test_public_ca_identity_not_indexed() -> None:
    fws = [
        _fw("R1", "DIR", certs=[("etc/root.pem", "s1")], creds=["u1:empty"]),
        _fw("R2", "DIR", certs=[("etc/root.pem", "s2")], creds=["u2:empty"]),
    ]
    for fw in fws:
        fw["certs"][0].update(subject="CN = GlobalSign Root CA", issuer="CN = GlobalSign Root CA")
    idx = idx_mod.build_index(fws)
    assert idx["cert_ids"] == {}


def test_index_stats_and_cred_hash_stability() -> None:
    assert INDEX["stats"]["firmware_count"] == 5
    assert INDEX["stats"]["file_hash_shared"] == 2
    assert idx_mod.cred_hash(["a:set", "b:empty"]) == idx_mod.cred_hash(["b:empty", "a:set"])
