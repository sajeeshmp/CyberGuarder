import os
import json
import streamlit as st

from datetime import datetime, timezone
from database import db_manager


def history_mode():

    if os.getenv("CYBERGUARD_LOCAL_HISTORY") == "1":
        return "local"

    return "session"


def initialize_session():

    if "scan_history" not in st.session_state:
        st.session_state.scan_history = []

    if "history_next_id" not in st.session_state:
        st.session_state.history_next_id = 1


def save_scan(scan_type, risk_result, ml_result=None):

    if history_mode() == "local":

        return db_manager.save_scan(
            scan_type,
            risk_result,
            ml_result
        )

    initialize_session()

    ml_result = ml_result or {}

    indicators = [
        {
            "source": item.get("source"),
            "name": item.get("name"),
            "severity": item.get("severity")
        }
        for item in risk_result["indicators"]
    ]

    scan_id = st.session_state.history_next_id

    record = {

        "id": scan_id,

        "created_at": datetime.now(
            timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S"),

        "scan_type": scan_type,

        "risk_score": risk_result["risk_score"],

        "risk_level": risk_result["risk_level"],

        "indicator_count": risk_result["indicator_count"],

        "indicators_json": json.dumps(indicators),

        "ml_prediction": ml_result.get("prediction"),

        "ml_phishing_score": ml_result.get(
            "phishing_confidence"
        )
    }

    st.session_state.scan_history.insert(
        0,
        record
    )

    st.session_state.history_next_id += 1

    return scan_id


def get_scan_history():

    if history_mode() == "local":
        return db_manager.get_scan_history()

    initialize_session()

    return list(st.session_state.scan_history)


def delete_scan(scan_id):

    if history_mode() == "local":

        db_manager.delete_scan(scan_id)
        return

    initialize_session()

    st.session_state.scan_history = [

        scan
        for scan in st.session_state.scan_history
        if scan["id"] != scan_id
    ]