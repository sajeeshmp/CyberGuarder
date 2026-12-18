import os
import re
import time
import hmac
import hashlib

import streamlit as st

from database.admin_manager import get_admin_analytics


def get_admin_digest():

    if os.getenv("CYBERGUARD_ENABLE_ADMIN") != "1":
        return None

    try:

        salt = st.secrets["admin"]["password_salt"]

        digest = st.secrets["admin"]["password_hash"]

        if (
            re.fullmatch(r"[0-9a-f]{32}", salt)
            and re.fullmatch(r"[0-9a-f]{64}", digest)
        ):

            return f"{salt}:{digest}"

    except Exception:

        return None

    return None


def admin_authenticated():

    digest = get_admin_digest()

    if digest is None:
        return False

    return (
        st.session_state.get("admin_digest") == digest
        and time.time() < st.session_state.get(
            "admin_expiry", 0
        )
    )


def authenticate_admin(token):

    credentials = get_admin_digest()

    if credentials is None or len(token) > 256:
        return False

    salt, expected_hash = credentials.split(":", 1)

    supplied_hash = hashlib.pbkdf2_hmac(
        "sha256",
        token.encode("utf-8"),
        bytes.fromhex(salt),
        600000
    ).hex()

    if hmac.compare_digest(
        supplied_hash,
        expected_hash
    ):

        st.session_state.admin_digest = credentials

        st.session_state.admin_expiry = (
            time.time() + 1800
        )

        return True

    return False


def render_admin_portal():

    st.markdown("# 🛡️ Administrator Portal")

    if get_admin_digest() is None:

        st.warning(
            "Administrator access is disabled."
        )

        return

    # Login gate

    if not admin_authenticated():

        st.info(
            "Authorized administrator access only."
        )

        with st.form(
            "admin_login",
            clear_on_submit=True
        ):

            token = st.text_input(
                "Administrator Password",
                type="password"
            )

            submitted = st.form_submit_button(
                "Secure Login"
            )

        if submitted:

            if authenticate_admin(token):

                st.rerun()

            else:

                st.error("Incorrect administrator password.")

        return

    # Protected administrator content

    st.success("Administrator authenticated.")

    if st.button("Logout", key="admin_logout"):

        st.session_state.pop(
            "admin_digest", None
        )

        st.session_state.pop(
            "admin_expiry", None
        )

        st.rerun()

    st.markdown("### Platform Analytics")

    render_maintenance_controls()

    records = get_admin_analytics()

    total = sum(
        row["total_scans"]
        for row in records
    )

    flagged = sum(
        row["flagged_scans"]
        for row in records
    )

    high_risk = sum(
        row["high_risk_scans"]
        for row in records
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Scans", total)
    col2.metric("Flagged Scans", flagged)
    col3.metric("High Risk", high_risk)

    if records:

        st.dataframe(
            records,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No analytics collected yet.")

def render_maintenance_controls():
    from database.admin_manager import (
        get_maintenance_mode,
        set_maintenance_mode
    )

    if not admin_authenticated():
        return

    st.divider()
    st.subheader("Website Control")

    maintenance = get_maintenance_mode()

    if maintenance:
        st.warning("Maintenance mode is ACTIVE")
        label = "Disable Maintenance Mode"
    else:
        st.success("Website is operational")
        label = "Enable Maintenance Mode"

    if st.button(label, key="admin_maintenance"):
        if not admin_authenticated():
            st.error("Administrator authentication required.")
            return

        set_maintenance_mode(not maintenance)
        st.rerun()

    st.caption(
        "Maintenance mode disables new message and URL scans. "
        "Other pages remain available."
    )
    st.divider()
