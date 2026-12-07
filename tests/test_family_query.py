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
    _fw("A", "DCS", files=[("usr/sbin/httpd", "h1")], certs=[("etc/cert.pem", "s1")],
        endpoints=["a.example.com", "b.example.com"], creds=["admin:empty"]),
    _fw("B", "DCS", files=[("usr/sbin/httpd", "h1")], endpoints=["x.only.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("C", "DIR", certs=[("etc/cert.pem", "s1")], endpoints=["y.only.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("D", "TEW", endpoints=["a.example.com", "b.example.com", "c.example.com"],
        creds=["root:set"], sdk=["other-sdk"]),
    _fw("E", "Vigor", endpoints=["z.only.com"], creds=["root:set"],
        sdk=["busybox 1.19"]),
]
INDEX = idx_mod.build_index(FWS)
EVIDENCE = [{"id": "E-A-1", "check_code": "UNAUTH_MGMT_ENDPOINT",
             "raw_ref": "usr/sbin/httpd@0x22690", "level": "E3", "confidence": 0.3}]


def test_levels_and_provenance() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX)
    got = {r["firmware_id"]: r for r in out["results"]}
    assert got["B"]["level"] == "confirmed"
    assert got["B"]["shared"][0]["path"] == "usr/sbin/httpd"
    assert "E-A-1" in got["B"]["evidence_refs"]
    assert got["C"]["level"] == "likely"
    assert got["D"]["level"] == "likely"
    assert got["E"]["level"] == "possible"


def test_self_excluded_and_actions_mapped() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX)
    assert all(r["firmware_id"] != "A" for r in out["results"])
    by_level = {r["level"]: r["action"] for r in out["results"]}
    assert by_level["confirmed"] == "block"
    assert by_level["likely"] == "monitor"
    assert by_level["possible"] == "upgrade"
    assert out["summary"] == {"confirmed": 1, "likely": 2, "possible": 1}


def test_top_limit_applied() -> None:
    out = q.impact(FWS[0], EVIDENCE, INDEX, top=1)
    assert len(out["results"]) == 1
    assert out["results"][0]["level"] == "confirmed"


def test_raw_ref_parsing() -> None:
    assert q.path_from_raw_ref("etc/httpd.ini:2") == "etc/httpd.ini"
    assert q.path_from_raw_ref("/usr/sbin/eventd@0x22690") == "usr/sbin/eventd"


def test_unresolvable_raw_ref_yields_no_confirmed() -> None:
    ev = [{"id": "E-A-2", "check_code": "UNAUTH_MGMT_ENDPOINT",
           "raw_ref": "missing/binary@0x10"}]
    out = q.impact(FWS[0], ev, INDEX)
    assert all(r["level"] != "confirmed" for r in out["results"])


def test_index_stats_and_cred_hash_stability() -> None:
    assert INDEX["stats"]["firmware_count"] == 5
    assert INDEX["stats"]["file_hash_shared"] == 1
    assert idx_mod.cred_hash(["a:set", "b:empty"]) == idx_mod.cred_hash(["b:empty", "a:set"])
