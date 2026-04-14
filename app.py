import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import json
import os

# ══════════════════════════════════════════════════
# 페이지 설정
# ══════════════════════════════════════════════════
st.set_page_config(
    page_title="HealOps 보안 대시보드",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── 폰트 & 글로벌 스타일
st.markdown("""
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;500;700&display=swap" rel="stylesheet">
<style>
html, body, [class*="css"] {
    font-family: 'Noto Sans KR', sans-serif !important;
}
.main-title {
    font-size: 2rem;
    font-weight: 700;
    color: #111827;
    margin: 0;
}
.main-sub {
    font-size: 0.88rem;
    color: #6B7280;
    margin-top: 0.3rem;
}
.badge-live {
    display: inline-block;
    background: #DCFCE7;
    color: #166534;
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 0.75rem;
    font-weight: 600;
    margin-left: 6px;
}
.badge-mock {
    display: inline-block;
    background: #FEF9C3;
    color: #854D0E;
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 0.75rem;
    font-weight: 600;
    margin-left: 6px;
}
.kpi-label {
    font-size: 0.8rem;
    color: #6B7280;
    font-weight: 500;
    margin-bottom: 2px;
}
.kpi-value {
    font-size: 2.2rem;
    font-weight: 700;
    color: #111827;
    line-height: 1.1;
}
.kpi-sub {
    font-size: 0.78rem;
    color: #9CA3AF;
    margin-top: 2px;
}
.section-title {
    font-size: 1rem;
    font-weight: 700;
    color: #111827;
    margin-bottom: 0.5rem;
}
</style>
""", unsafe_allow_html=True)

# ══════════════════════════════════════════════════
# 상수
# ══════════════════════════════════════════════════
SEVERITY_ORDER  = ["Critical", "High", "Medium", "Low"]
SEVERITY_COLORS = {
    "Critical": "#EF4444",
    "High":     "#F97316",
    "Medium":   "#EAB308",
    "Low":      "#22C55E",
}
TYPE_COLORS = {
    "XSS":              "#3B82F6",
    "SQLi":             "#8B5CF6",
    "CommandInjection": "#EF4444",
    "SSRF":             "#F97316",
    "PathTraversal":    "#EAB308",
    "BruteForce":       "#22C55E",
}
PLOTLY_TPL = "plotly_white"
CHART_BG   = "rgba(0,0,0,0)"
LAYOUT_BASE = dict(
    template=PLOTLY_TPL,
    paper_bgcolor=CHART_BG,
    plot_bgcolor=CHART_BG,
    margin=dict(t=30, b=20, l=10, r=10),
    font=dict(family="Noto Sans KR, sans-serif", size=12, color="#374151"),
)


# ══════════════════════════════════════════════════
# 데이터 로드
# ══════════════════════════════════════════════════
@st.cache_data
def load_data():
    for fname in ("nvd_data.json", "mock_data.json"):
        if os.path.exists(fname):
            with open(fname, encoding="utf-8") as f:
                raw = json.load(f)
            df = pd.DataFrame(raw["events"])
            df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
            df = df.dropna(subset=["timestamp"])
            for col in ("cvss_score", "attack_vector", "cwe_id", "source_ip"):
                if col not in df.columns:
                    df[col] = None
            return df, raw.get("source", ""), raw.get("period", ""), fname
    st.error("데이터 파일을 찾을 수 없습니다.")
    st.stop()

df, data_source, data_period, data_file = load_data()
is_nvd = data_file == "nvd_data.json"


# ══════════════════════════════════════════════════
# 사이드바
# ══════════════════════════════════════════════════
with st.sidebar:
    st.markdown("### 🔍 필터")
    st.divider()

    sel_severity = st.selectbox("심각도",    ["전체"] + SEVERITY_ORDER)
    sel_type     = st.selectbox("이벤트 유형", ["전체"] + sorted(df["type"].dropna().unique().tolist()))
    sel_status   = st.selectbox("처리 상태",  ["전체"] + sorted(df["status"].dropna().unique().tolist()))

    st.divider()
    date_min = df["timestamp"].dt.date.min()
    date_max = df["timestamp"].dt.date.max()
    sel_dates = st.date_input("날짜 범위", value=(date_min, date_max),
                              min_value=date_min, max_value=date_max)

    sel_cvss = (0.0, 10.0)
    if is_nvd and df["cvss_score"].notna().any():
        st.divider()
        sel_cvss = st.slider("CVSS 점수 범위", 0.0, 10.0, (0.0, 10.0), 0.1)

    st.divider()
    st.caption(f"📅 {date_min} ~ {date_max}")
    st.caption(f"📊 전체 {len(df):,}건")


# ── 필터 적용
flt = df.copy()
if sel_severity != "전체": flt = flt[flt["severity"] == sel_severity]
if sel_type     != "전체": flt = flt[flt["type"]     == sel_type]
if sel_status   != "전체": flt = flt[flt["status"]   == sel_status]
if isinstance(sel_dates, (list, tuple)) and len(sel_dates) == 2:
    d0, d1 = pd.Timestamp(sel_dates[0]), pd.Timestamp(sel_dates[1])
    flt = flt[(flt["timestamp"] >= d0) & (flt["timestamp"] <= d1 + pd.Timedelta("1D"))]
if is_nvd and df["cvss_score"].notna().any():
    flt = flt[flt["cvss_score"].isna() |
              ((flt["cvss_score"] >= sel_cvss[0]) & (flt["cvss_score"] <= sel_cvss[1]))]


# ══════════════════════════════════════════════════
# 헤더
# ══════════════════════════════════════════════════
badge_html = (
    '<span class="badge-live">● NVD Live Data</span>'
    if is_nvd else
    '<span class="badge-mock">⚠ Mock Data</span>'
)
st.markdown(f"""
<div style="padding-bottom:0.8rem; border-bottom:1px solid #E5E7EB; margin-bottom:1.2rem;">
  <div style="display:flex; align-items:center; gap:0.5rem;">
    <span style="font-size:1.8rem;">🛡️</span>
    <span class="main-title">HealOps 보안 이벤트 대시보드</span>
    {badge_html}
  </div>
  <div class="main-sub">실시간 위협 탐지 및 자가 치유 파이프라인 모니터링 — {data_period} 기준</div>
</div>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════
# KPI 카드
# ══════════════════════════════════════════════════
total   = len(flt)
blocked = len(flt[flt["status"]   == "Blocked"])
detected= len(flt[flt["status"]   == "Detected"])
critical= len(flt[flt["severity"] == "Critical"])
pct     = lambda n: f"전체의 {round(n/total*100) if total else 0}%"

avg_cvss_txt = ""
if is_nvd and flt["cvss_score"].notna().any():
    avg_cvss_txt = f'평균 CVSS {flt["cvss_score"].mean():.1f}'

k1, k2, k3, k4 = st.columns(4)
for col, icon, label, val, sub in [
    (k1, "📋", "전체 이벤트",    f"{total:,}",    f"필터 적용 ({total}/{len(df):,}건)"),
    (k2, "🚫", "차단 (Blocked)", f"{blocked:,}",  pct(blocked)),
    (k3, "🔍", "탐지 (Detected)",f"{detected:,}", pct(detected)),
    (k4, "🔴", "위험 (Critical)",f"{critical:,}", avg_cvss_txt or pct(critical)),
]:
    with col:
        st.markdown(f"""
        <div style="background:#F9FAFB;border:1px solid #E5E7EB;border-radius:12px;padding:1rem 1.2rem;">
          <div class="kpi-label">{icon} {label}</div>
          <div class="kpi-value">{val}</div>
          <div class="kpi-sub">{sub}</div>
        </div>
        """, unsafe_allow_html=True)

st.markdown("<div style='margin-top:1.5rem'></div>", unsafe_allow_html=True)


# ══════════════════════════════════════════════════
# ROW 1: 도넛 차트 | 심각도 바 차트
# ══════════════════════════════════════════════════
col_donut, col_bar = st.columns([3, 2])

with col_donut:
    st.markdown('<div class="section-title">📊 이벤트 유형별 분포</div>', unsafe_allow_html=True)
    if not flt.empty:
        type_cnt = flt["type"].value_counts().reset_index()
        type_cnt.columns = ["type", "count"]
        fig_donut = px.pie(
            type_cnt, values="count", names="type",
            hole=0.52,
            color="type",
            color_discrete_map=TYPE_COLORS,
        )
        fig_donut.update_traces(
            textposition="outside",
            textinfo="label+percent",
            textfont=dict(size=12, family="Noto Sans KR, sans-serif"),
            pull=[0.03] * len(type_cnt),
        )
        fig_donut.update_layout(
            **LAYOUT_BASE,
            height=360,
            showlegend=True,
            legend=dict(orientation="h", yanchor="bottom", y=-0.2, x=0.5, xanchor="center"),
        )
        st.plotly_chart(fig_donut, use_container_width=True)
    else:
        st.info("데이터가 없습니다.")

with col_bar:
    st.markdown('<div class="section-title">📈 심각도별 현황</div>', unsafe_allow_html=True)
    if not flt.empty:
        sev_cnt = (
            flt["severity"].value_counts()
            .reindex(SEVERITY_ORDER, fill_value=0)
            .reset_index()
        )
        sev_cnt.columns = ["severity", "count"]
        fig_bar = px.bar(
            sev_cnt, x="severity", y="count",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            text="count",
            labels={"severity": "심각도", "count": "건수"},
        )
        fig_bar.update_traces(
            textposition="outside",
            textfont=dict(size=12),
        )
        fig_bar.update_layout(
            **LAYOUT_BASE,
            height=360,
            showlegend=False,
            xaxis_title="",
            yaxis_title="건수",
            bargap=0.3,
        )
        st.plotly_chart(fig_bar, use_container_width=True)
    else:
        st.info("데이터가 없습니다.")

st.divider()


# ══════════════════════════════════════════════════
# ROW 2: 월별 추세 (전체 너비)
# ══════════════════════════════════════════════════
st.markdown('<div class="section-title">📅 월별 취약점 추세</div>', unsafe_allow_html=True)
if not flt.empty:
    trend = flt.copy()
    trend["month"] = trend["timestamp"].dt.to_period("M").astype(str)
    monthly = (
        trend.groupby(["month", "type"])
        .size()
        .reset_index(name="count")
        .sort_values("month")
    )
    fig_trend = px.line(
        monthly, x="month", y="count", color="type",
        markers=True,
        color_discrete_map=TYPE_COLORS,
        labels={"month": "", "count": "건수", "type": "유형"},
    )
    fig_trend.update_traces(line=dict(width=2), marker=dict(size=5))
    fig_trend.update_layout(
        **LAYOUT_BASE,
        height=280,
        legend=dict(orientation="h", yanchor="bottom", y=-0.3, x=0),
        xaxis=dict(tickangle=-30, tickfont=dict(size=10)),
    )
    st.plotly_chart(fig_trend, use_container_width=True)
else:
    st.info("데이터가 없습니다.")

st.divider()


# ══════════════════════════════════════════════════
# ROW 3: 히트맵 | CVSS 분포 | 공격 벡터
# ══════════════════════════════════════════════════
has_cvss = is_nvd and flt["cvss_score"].notna().any()
has_av   = is_nvd and flt["attack_vector"].notna().any()

if has_cvss and has_av:
    col_heat, col_cvss, col_av = st.columns([4, 3, 2])
elif has_cvss or has_av:
    col_heat, col_right = st.columns([3, 2])
    col_cvss = col_right if has_cvss else None
    col_av   = col_right if has_av   else None
else:
    col_heat = st.columns(1)[0]
    col_cvss = col_av = None

with col_heat:
    st.markdown('<div class="section-title">🗺️ 유형 × 심각도 히트맵</div>', unsafe_allow_html=True)
    if not flt.empty:
        pivot = (
            flt.pivot_table(index="type", columns="severity",
                            values="id", aggfunc="count", fill_value=0)
            .reindex(columns=SEVERITY_ORDER, fill_value=0)
        )
        fig_heat = px.imshow(
            pivot,
            color_continuous_scale=[[0, "#F0FDF4"], [0.4, "#FEF9C3"], [0.7, "#FEE2E2"], [1, "#EF4444"]],
            text_auto=True,
            aspect="auto",
            labels=dict(x="심각도", y="이벤트 유형", color="건수"),
        )
        fig_heat.update_layout(**LAYOUT_BASE, height=280, coloraxis_showscale=False)
        fig_heat.update_traces(textfont=dict(size=13, color="#111827"))
        st.plotly_chart(fig_heat, use_container_width=True)

if has_cvss:
    with col_cvss:
        st.markdown('<div class="section-title">📉 CVSS 점수 분포</div>', unsafe_allow_html=True)
        cvss_df = flt[flt["cvss_score"].notna()]
        fig_cvss = px.histogram(
            cvss_df, x="cvss_score", nbins=20,
            color_discrete_sequence=["#3B82F6"],
            labels={"cvss_score": "CVSS 점수"},
        )
        fig_cvss.update_layout(
            **LAYOUT_BASE, height=280,
            bargap=0.08, showlegend=False,
            xaxis=dict(range=[0, 10]),
            yaxis_title="건수",
        )
        mean_val = cvss_df["cvss_score"].mean()
        fig_cvss.add_vline(
            x=mean_val, line_dash="dash", line_color="#EF4444",
            annotation_text=f"평균 {mean_val:.1f}",
            annotation_position="top right",
            annotation_font_color="#EF4444",
        )
        st.plotly_chart(fig_cvss, use_container_width=True)

if has_av:
    with col_av:
        st.markdown('<div class="section-title">🌐 공격 벡터</div>', unsafe_allow_html=True)
        av_df = flt[flt["attack_vector"].notna()]["attack_vector"].value_counts().reset_index()
        av_df.columns = ["attack_vector", "count"]
        fig_av = px.pie(
            av_df, values="count", names="attack_vector",
            hole=0.52,
            color_discrete_sequence=px.colors.qualitative.Set2,
        )
        fig_av.update_traces(
            textposition="outside",
            textinfo="percent+label",
            textfont=dict(size=10),
        )
        fig_av.update_layout(**LAYOUT_BASE, height=280, showlegend=False)
        st.plotly_chart(fig_av, use_container_width=True)

st.divider()


# ══════════════════════════════════════════════════
# 국내 컴플라이언스 현황 (ISMS-P)
# ══════════════════════════════════════════════════
st.markdown('<div class="section-title">🇰🇷 국내 컴플라이언스 현황 (ISMS-P)</div>', unsafe_allow_html=True)
st.caption("NVD CVE 데이터를 ISMS-P(정보보호 및 개인정보보호 관리체계) 통제항목에 매핑한 결과입니다.")

# ── ISMS-P 통제항목 매핑
ISMS_MAP = {
    "2.10 소프트웨어 개발 보안": ["XSS", "SQLi", "CommandInjection"],
    "2.6 접근통제":             ["PathTraversal", "SSRF"],
    "2.5 인증 및 권한관리":      ["BruteForce"],
}
ISMS_DESC = {
    "2.10 소프트웨어 개발 보안": "입력값 검증 미흡(XSS·SQLi·명령어 삽입) — 시큐어코딩 적용 필요",
    "2.6 접근통제":             "경로 탐색·SSRF — 서버 리소스 접근 통제 강화 필요",
    "2.5 인증 및 권한관리":      "무차별 대입 공격 — 계정 잠금·MFA 정책 점검 필요",
}
ISMS_COLORS = {
    "2.10 소프트웨어 개발 보안": "#3B82F6",
    "2.6 접근통제":             "#F97316",
    "2.5 인증 및 권한관리":      "#8B5CF6",
}

# ── KPI 계산
urgent     = len(flt[flt["cvss_score"] >= 9.0]) if is_nvd and flt["cvss_score"].notna().any() else 0
high_risk  = len(flt[flt["cvss_score"] >= 7.0]) if is_nvd and flt["cvss_score"].notna().any() else 0
isms_counts = {
    domain: len(flt[flt["type"].isin(types)])
    for domain, types in ISMS_MAP.items()
}

# ── ISMS-P KPI 카드
c1, c2, c3, c4 = st.columns(4)
kpi_data = [
    (c1, "🚨", "긴급 패치 대상\n(CVSS ≥ 9.0)",
     f"{urgent:,}건",
     "ISMS-P 2.9.3 — 즉시 조치 필요",
     "#FEE2E2", "#991B1B"),
    (c2, "⚠️", "고위험 취약점\n(CVSS ≥ 7.0)",
     f"{high_risk:,}건",
     f"전체의 {round(high_risk/total*100) if total else 0}%",
     "#FFEDD5", "#9A3412"),
    (c3, "💻", "2.10 개발 보안\n(XSS·SQLi·명령어삽입)",
     f"{isms_counts['2.10 소프트웨어 개발 보안']:,}건",
     "시큐어코딩 적용 점검",
     "#DBEAFE", "#1E40AF"),
    (c4, "🔐", "2.5/2.6 접근·인증\n(경로탐색·SSRF·무차별대입)",
     f"{isms_counts['2.6 접근통제'] + isms_counts['2.5 인증 및 권한관리']:,}건",
     "접근통제·계정정책 점검",
     "#F3E8FF", "#6B21A8"),
]
for col, icon, label, val, sub, bg, tc in kpi_data:
    with col:
        st.markdown(f"""
        <div style="background:{bg};border-radius:12px;padding:1rem 1.2rem;">
          <div style="font-size:0.78rem;color:{tc};font-weight:600;white-space:pre-line;">{icon} {label}</div>
          <div style="font-size:1.8rem;font-weight:700;color:{tc};line-height:1.2;margin-top:0.3rem;">{val}</div>
          <div style="font-size:0.75rem;color:{tc};opacity:0.8;margin-top:0.2rem;">{sub}</div>
        </div>
        """, unsafe_allow_html=True)

st.markdown("<div style='margin-top:1.2rem'></div>", unsafe_allow_html=True)

# ── ISMS-P 통제항목별 바 차트 + 설명
col_isms_chart, col_isms_desc = st.columns([3, 2])

with col_isms_chart:
    isms_df = pd.DataFrame([
        {"통제항목": domain, "취약점 수": cnt}
        for domain, cnt in isms_counts.items()
    ])
    fig_isms = px.bar(
        isms_df, x="취약점 수", y="통제항목",
        orientation="h",
        color="통제항목",
        color_discrete_map=ISMS_COLORS,
        text="취약점 수",
        labels={"취약점 수": "CVE 건수", "통제항목": ""},
    )
    fig_isms.update_traces(textposition="outside", textfont=dict(size=12))
    fig_isms.update_layout(
        **LAYOUT_BASE,
        height=220,
        showlegend=False,
        xaxis_title="CVE 건수",
        yaxis=dict(tickfont=dict(size=11)),
    )
    st.plotly_chart(fig_isms, use_container_width=True)

with col_isms_desc:
    st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
    for domain, desc in ISMS_DESC.items():
        color = ISMS_COLORS[domain]
        st.markdown(f"""
        <div style="border-left:4px solid {color};padding:0.5rem 0.8rem;margin-bottom:0.7rem;background:#F9FAFB;border-radius:0 8px 8px 0;">
          <div style="font-size:0.8rem;font-weight:700;color:{color};">{domain}</div>
          <div style="font-size:0.78rem;color:#374151;margin-top:2px;">{desc}</div>
        </div>
        """, unsafe_allow_html=True)

st.divider()


# ══════════════════════════════════════════════════
# 이벤트 목록
# ══════════════════════════════════════════════════
st.markdown('<div class="section-title">📋 이벤트 목록</div>', unsafe_allow_html=True)

SEV_STYLE = {
    "Critical": "background-color:#FEE2E2; color:#991B1B",
    "High":     "background-color:#FFEDD5; color:#9A3412",
    "Medium":   "background-color:#FEF9C3; color:#854D0E",
    "Low":      "background-color:#DCFCE7; color:#166534",
}
STA_STYLE = {
    "Blocked":    "background-color:#FEE2E2; color:#991B1B",
    "Detected":   "background-color:#FEF9C3; color:#854D0E",
    "Monitoring": "background-color:#DBEAFE; color:#1E40AF",
}

if not flt.empty:
    base_cols  = ["id", "timestamp", "type", "severity", "status"]
    extra_cols = []
    if is_nvd:
        if flt["cvss_score"].notna().any():    extra_cols.append("cvss_score")
        if flt["attack_vector"].notna().any(): extra_cols.append("attack_vector")
        if flt["cwe_id"].notna().any():        extra_cols.append("cwe_id")
    else:
        if flt["source_ip"].notna().any():     extra_cols.append("source_ip")
    show_cols = base_cols + extra_cols + ["description"]

    RENAME = {
        "id": "ID", "timestamp": "발생 시각", "type": "유형",
        "severity": "심각도", "status": "상태",
        "cvss_score": "CVSS", "attack_vector": "공격 벡터",
        "cwe_id": "CWE", "source_ip": "출발지 IP", "description": "설명",
    }
    disp = (
        flt[show_cols]
        .rename(columns=RENAME)
        .sort_values("발생 시각", ascending=False)
    )
    styled = (
        disp.style
        .map(lambda v: SEV_STYLE.get(v, ""), subset=["심각도"])
        .map(lambda v: STA_STYLE.get(v, ""), subset=["상태"])
    )
    st.dataframe(styled, use_container_width=True, hide_index=True, height=400)
    st.caption(f"총 {len(disp):,}건 표시 중")
else:
    st.warning("⚠️ 필터 조건에 맞는 이벤트가 없습니다.")

# ── 푸터
st.divider()
badge = "NVD CVE 실데이터" if is_nvd else "Mock 데이터"
st.caption(f"🛡️ HealOps Security Dashboard — S-개발자 4기 토이프로젝트 | {badge} 기반")
