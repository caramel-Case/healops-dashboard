#!/usr/bin/env python3
"""
NVD CVE 데이터 수집 스크립트
=============================================
웹 취약점 관련 CVE 6종을 NVD 공식 API에서 수집합니다.

NVD API v2.0 제약:
  - 날짜 범위: 한 요청당 최대 120일
  - 페이지 크기: 최대 2000건 (resultsPerPage)
  - Rate-limit (API 키 없음): 5 req / 30s

사용법:
    python fetch_nvd_data.py
결과: nvd_data.json 저장
"""
import requests
import json
import time
import sys
from datetime import datetime, timezone, timedelta

# ── CWE → 이벤트 유형 매핑
CWE_MAP = {
    "CWE-79":  "XSS",
    "CWE-89":  "SQLi",
    "CWE-78":  "CommandInjection",
    "CWE-918": "SSRF",
    "CWE-22":  "PathTraversal",
    "CWE-307": "BruteForce",
}

BASE_URL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DATE_START = datetime(2020, 1, 1, tzinfo=timezone.utc)
DATE_END   = datetime(2024, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
CHUNK_DAYS = 115          # 120일 한도보다 여유있게
PER_PAGE   = 2000         # 요청당 최대 건수
SLEEP_SEC  = 8            # API 키 없는 경우 rate-limit 대기


def _fmt(dt: datetime) -> str:
    """NVD API가 요구하는 ISO-8601 형식으로 변환."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _date_chunks(start: datetime, end: datetime, days: int):
    """start~end 를 days일 단위 청크로 분할."""
    cur = start
    while cur < end:
        chunk_end = min(cur + timedelta(days=days) - timedelta(seconds=1), end)
        yield cur, chunk_end
        cur = chunk_end + timedelta(seconds=1)


def _cvss_info(metrics: dict) -> tuple[str, float, str]:
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if key in metrics:
            d = metrics[key][0]["cvssData"]
            severity = d.get("baseSeverity", "MEDIUM").capitalize()
            score    = float(d.get("baseScore", 5.0))
            av       = d.get("attackVector", "NETWORK")
            if av == "ADJACENT_NETWORK":
                av = "ADJACENT"
            return severity, score, av
    if "cvssMetricV2" in metrics:
        score = float(metrics["cvssMetricV2"][0]["cvssData"]["baseScore"])
        if   score >= 7.0: severity = "High"
        elif score >= 4.0: severity = "Medium"
        else:              severity = "Low"
        return severity, score, "NETWORK"
    return "Medium", 5.0, "NETWORK"


def _status(score: float) -> str:
    if   score >= 9.0: return "Blocked"
    elif score >= 7.0: return "Detected"
    else:              return "Monitoring"


def _fetch_page(cwe_id: str, start: datetime, end: datetime,
                start_index: int = 0) -> dict | None:
    """단일 페이지 요청. 실패 시 None 반환."""
    params = {
        "cweId":          cwe_id,
        "pubStartDate":   _fmt(start),
        "pubEndDate":     _fmt(end),
        "resultsPerPage": PER_PAGE,
        "startIndex":     start_index,
    }
    try:
        r = requests.get(BASE_URL, params=params, timeout=30)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.Timeout:
        print(f"\n  [오류] 타임아웃 (startIndex={start_index})", file=sys.stderr)
    except Exception as e:
        print(f"\n  [오류] {e}", file=sys.stderr)
    return None


def fetch_cwe(cwe_id: str, event_type: str) -> list[dict]:
    """CWE 하나에 대한 전체 기간·전체 페이지 수집."""
    results = []
    req_count = 0  # rate-limit 카운터

    for chunk_start, chunk_end in _date_chunks(DATE_START, DATE_END, CHUNK_DAYS):
        start_index = 0
        while True:
            if req_count > 0:
                time.sleep(SLEEP_SEC)
            data = _fetch_page(cwe_id, chunk_start, chunk_end, start_index)
            req_count += 1

            if data is None:
                break

            total_results = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])

            for v in vulns:
                cve     = v["cve"]
                metrics = cve.get("metrics", {})
                severity, score, av = _cvss_info(metrics)
                desc = next(
                    (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
                    ""
                )
                if len(desc) > 220:
                    desc = desc[:217] + "..."
                ts = cve.get("published", "")[:19]

                results.append({
                    "id":            cve["id"],
                    "timestamp":     ts,
                    "type":          event_type,
                    "severity":      severity,
                    "cvss_score":    round(score, 1),
                    "attack_vector": av,
                    "cwe_id":        cwe_id,
                    "status":        _status(score),
                    "description":   desc,
                })

            # 다음 페이지 필요 여부 확인
            start_index += len(vulns)
            if start_index >= total_results or not vulns:
                break

    return results


def main() -> None:
    start_str = DATE_START.strftime("%Y-%m-%d")
    end_str   = DATE_END.strftime("%Y-%m-%d")

    print("=" * 55)
    print("  NVD CVE 데이터 수집 시작")
    print(f"  기간: {start_str} ~ {end_str}")
    print(f"  CWE : {', '.join(CWE_MAP.keys())}")
    print(f"  방식: 120일 청크 분할 + 페이지네이션")
    print("=" * 55)

    all_events: list[dict] = []
    total = len(CWE_MAP)

    for i, (cwe_id, event_type) in enumerate(CWE_MAP.items(), 1):
        print(f"[{i}/{total}] {cwe_id:10s} ({event_type:20s}) ... ", end="", flush=True)
        events = fetch_cwe(cwe_id, event_type)
        all_events.extend(events)
        print(f"{len(events):5d} 건")

    print()
    print(f"✅  총 {len(all_events)}건 수집 완료")

    out = {
        "source":     "NVD (National Vulnerability Database)",
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "period":     f"{start_str} ~ {end_str}",
        "events":     all_events,
    }
    with open("nvd_data.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print("💾  nvd_data.json 저장 완료")
    print()
    print("→ 이제 'streamlit run app.py' 를 실행하면 NVD 데이터가 자동 로드됩니다.")


if __name__ == "__main__":
    main()
