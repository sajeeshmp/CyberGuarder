import json
import streamlit as st
import plotly.graph_objects as go

from collections import Counter


CYAN = "#00F5FF"
PURPLE = "#C026FF"
GREEN = "#00FF9D"
AMBER = "#FFD000"
RED = "#FF174E"


def style_chart(fig, height=280):

    fig.update_layout(
        height=height,
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#DDE5F5"),
        modebar=dict(
            bgcolor="rgba(0,0,0,0)",
            color="#9CAEC9",
            activecolor="#00F5FF"
        ),
        margin=dict(l=15, r=15, t=20, b=20)
    )

    return fig


def render_dashboard_analytics(history, stat_card):

    total = len(history)

    flagged = sum(
        1 for scan in history
        if scan["risk_score"] > 0
        or scan["ml_prediction"] == "phishing"
    )

    high_risk = sum(
        1 for scan in history
        if scan["risk_level"] in ["High", "Critical"]
    )

    no_warnings = total - flagged

    # BENTO STATISTICS

    st.markdown("### Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    statistics = [
        (
            col1, "total_card",
            "TOTAL SCANS", total,
            "Saved security scans", "🔍"
        ),
        (
            col2, "flagged_card",
            "FLAGGED SCANS", flagged,
            "Rule-based or ML warnings", "⚠️"
        ),
        (
            col3, "risk_card",
            "HIGH RISK", high_risk,
            "High and critical scores", "🚨"
        ),
        (
            col4, "clean_card",
            "NO WARNINGS", no_warnings,
            "No detected warning flags", "🛡️"
        )
    ]

    for column, key, label, value, description, icon in statistics:

        with column:

            with st.container(key=key):

                stat_card(
                    label,
                    value,
                    description,
                    icon
                )

    st.markdown("### Threat Intelligence Analytics")

    if not history:

        st.info("Complete a security scan to view analytics.")
        return

    chart1, chart2, chart3 = st.columns(
        [1.3, 1, 1]
    )

    # RISK DISTRIBUTION CHART

    with chart1:

        with st.container(
            border=True,
            key="risk_distribution"
        ):

            st.markdown("#### Risk Distribution")

            counts = Counter(
                scan["risk_level"]
                for scan in history
            )

            levels = [
                "No indicators detected",
                "Low",
                "Medium",
                "High",
                "Critical"
            ]

            values = [
                counts[level]
                for level in levels
            ]

            fig = go.Figure(
                go.Bar(
                    x=["None", "Low", "Medium", "High", "Critical"],
                    y=values,
                    marker_color=[
                        GREEN,
                        CYAN,
                        AMBER,
                        "#FF52CB",
                        RED
                    ],
                    text=values,
                    textposition="auto"
                )
            )

            fig.update_yaxes(
                gridcolor="rgba(255,255,255,0.08)",
                rangemode="tozero"
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
                config={
                    "displayModeBar": True,
                    "displaylogo": False,
                    "toImageButtonOptions": {
                        "format": "png",
                        "scale": 2
                    }
                }
            )

    # SCAN TYPE DONUT

    with chart2:

        with st.container(
            border=True,
            key="scan_distribution"
        ):

            st.markdown("#### Scan Types")

            scan_types = Counter(
                scan["scan_type"]
                for scan in history
            )

            fig = go.Figure(
                go.Pie(
                    labels=["Message", "URL"],
                    values=[
                        scan_types["Message"],
                        scan_types["URL"]
                    ],
                    hole=0.68,
                    sort=False,
                    marker=dict(
                        colors=[CYAN, PURPLE],
                        line=dict(
                            color="#080A12",
                            width=3
                        )
                    ),
                    pull=[0.025, 0.025],
                    textinfo="percent"
                )
            )

            fig.add_annotation(
                text=f"<b>{total}</b>",
                x=0.5,
                y=0.5,
                showarrow=False,
                font=dict(size=28, color="#FFFFFF")
            )

            fig.update_layout(
                legend=dict(
                    orientation="h",
                    x=0.5,
                    y=-0.05,
                    xanchor="center"
                )
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True,
                config={
                    "displayModeBar": True,
                    "displaylogo": False,
                    "toImageButtonOptions": {
                        "format": "png",
                        "scale": 2
                    }
                }
            )

    # LATEST SCAN RISK GAUGE

    with chart3:

        with st.container(
            border=True,
            key="risk_gauge"
        ):

            st.markdown("#### Latest Scan Risk")

            latest = history[0]

            score = latest["risk_score"]

            fig = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=score,
                    number={
                        "suffix": "/100",
                        "font": {
                            "size": 30,
                            "color": "#FFFFFF"
                        }
                    },
                    gauge={
                        "axis": {
                            "range": [0, 100],
                            "tickcolor": "#A3ABC2"
                        },
                        "bar": {
                            "color": CYAN,
                            "thickness": 0.3
                        },
                        "bgcolor": "#11111B",
                        "borderwidth": 1,
                        "bordercolor": "#00E5FF",
                        "steps": [
                            {"range": [0, 20], "color": "#00FFA3"},
                            {"range": [20, 45], "color": "#FFD000"},
                            {"range": [45, 70], "color": "#FF7A00"},
                            {"range": [70, 100], "color": "#FF174E"}
                        ]
                    }
                )
            )

            st.plotly_chart(
                style_chart(fig, height=235),
                use_container_width=True,
                config={
                    "displayModeBar": True,
                    "displaylogo": False,
                    "toImageButtonOptions": {
                        "format": "png",
                        "scale": 2
                    }
                }
            )

            st.caption(
                f'Latest result: {latest["risk_level"]}'
            )

            st.caption("Rule-based score, not a probability.")

    # COMMON WARNING INDICATORS

    indicators = Counter()

    for scan in history:

        items = json.loads(scan["indicators_json"])

        for item in items:

            if item.get("name"):
                indicators[item["name"]] += 1

    if indicators:

        with st.container(
            border=True,
            key="warning_chart"
        ):

            st.markdown("#### Most Common Warning Indicators")

            top = indicators.most_common(8)

            fig = go.Figure(
                go.Bar(
                    x=[count for name, count in top],
                    y=[name for name, count in top],
                    orientation="h",
                    marker_color=PURPLE
                )
            )

            fig.update_yaxes(autorange="reversed")

            st.plotly_chart(
                style_chart(fig, height=320),
                use_container_width=True,
                config={
                    "displayModeBar": True,
                    "displaylogo": False,
                    "toImageButtonOptions": {
                        "format": "png",
                        "scale": 2
                    }
                }
            )