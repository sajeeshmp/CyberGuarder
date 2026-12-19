from components.admin import render_admin_portal
from components.reports import generate_pdf_report
from components.dashboard import render_dashboard_analytics
from core.recommendations import generate_recommendations
from database.history_service import (
    save_scan,
    get_scan_history,
    delete_scan,
    history_mode
)
from pathlib import Path
import streamlit as st
import sqlite3
from database.admin_manager import record_analytics
from core.analyzer import analyze_input
from core.ml_service import predict_saved_message
from core.url_analyzer import analyze_url
from core.risk_engine import calculate_risk
from core.threat_intelligence import (
    check_url_reputation,
    get_threat_feed
)
# --------------------------------------------------
# CYBERGUARDER - MAIN APPLICATION
# --------------------------------------------------

st.set_page_config(
    page_title="CyberGuarder | Security Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Load custom CSS
CSS_PATH = Path(__file__).parent / "assets" / "styles.css"

if CSS_PATH.exists():
    st.markdown(
        f"<style>{CSS_PATH.read_text(encoding='utf-8')}</style>",
        unsafe_allow_html=True
    )

# Session state
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "selected_page" not in st.session_state:
    st.session_state.selected_page = "Dashboard"


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

with st.container(key="top_navigation"):

    brand, *nav_columns = st.columns(
        [1.8, 1.1, 1.7, 1.2, 1.2, 0.8],
        vertical_alignment="center"
    )

    with brand:

        st.markdown(
            """
            <div class="single-nav-brand">
                <span>\U0001F6E1\uFE0E</span> CyberGuarder
            </div>
            """,
            unsafe_allow_html=True
        )

    pages = [
        "Dashboard",
        "Message Analyzer",
        "URL Scanner",
        "Scan History",
        "About"
    ]

    for column, page in zip(nav_columns, pages):

        with column:

            st.button(
                page,
                key=f"nav_{page}",
                type=(
                    "primary"
                    if st.session_state.selected_page == page
                    else "secondary"
                ),
                use_container_width=True,
                on_click=st.session_state.update,
                kwargs={"selected_page": page}
            )

selected_page = st.session_state.selected_page


# --------------------------------------------------
# REUSABLE HEADER
# --------------------------------------------------

def page_header(title, subtitle):
    st.markdown(
        f"""
        <div class="page-header">
            <div>
                <h1>{title}</h1>
                <p>{subtitle}</p>
            </div>
            <div class="system-tag">
                ● SYSTEM INITIALIZED
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )


def stat_card(label, value, description, icon):
    st.markdown(
        f"""
        <div class="stat-card">
            <div class="stat-top">
                <span>{label}</span>
                <span class="stat-icon">{icon}</span>
            </div>
            <h2>{value}</h2>
            <p>{description}</p>
        </div>
        """,
        unsafe_allow_html=True
    )


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------


# Global maintenance mode
if selected_page in ("Message Analyzer", "URL Scanner"):
    from database.admin_manager import get_maintenance_mode

    if get_maintenance_mode():
        st.warning("CyberGuarder is temporarily under maintenance.")
        st.info(
            "Scanning services are temporarily unavailable. "
            "Please try again later."
        )
        st.stop()

if selected_page == "Dashboard":

    page_header(
        "Security Dashboard",
        "Monitor, analyse and understand potential digital threats."
    )

    st.markdown(
        """
        <div class="welcome-card">
            <div>
                <span class="eyebrow">WELCOME TO CYBERGUARDER</span>
                <h2>Your Digital Security Starts Here.</h2>
                <p>
                    Analyse suspicious messages and URLs.
                    Identify potential threats before they cause harm.
                </p>
            </div>
            <div class="welcome-shield">🛡️</div>
        </div>
        """,
        unsafe_allow_html=True
    )

    history = get_scan_history()
    total_scans = len(history)

    render_dashboard_analytics(
        history,
        stat_card
    )

    recent_col, action_col = st.columns([2, 1])

    with recent_col:

        with st.container(
            border=True,
            key="recent_scans_panel"
        ):

            st.markdown("### Recent Scans")

            if history:

                recent = [
                    {
                        "Type": scan["scan_type"],
                        "Risk Score": scan["risk_score"],
                        "Risk Level": scan["risk_level"],
                        "Time (UTC)": scan["created_at"],
                        "ML Result": scan["ml_prediction"] or "Not Evaluated"
                    }
                    for scan in history[:5]
                ]

                st.dataframe(
                    recent,
                    use_container_width=True,
                    hide_index=True,
                    column_config={
                        "Risk Score": st.column_config.ProgressColumn(
                            "Risk Score",
                            min_value=0,
                            max_value=100,
                            format="%d"
                        )
                    }
                )

                st.button(
                    "View All Scans",
                    key="quick_history",
                    use_container_width=True,
                    on_click=st.session_state.update,
                    kwargs={"selected_page": "Scan History"}
                )

            else:

                st.info("No completed scans yet.")

    with action_col:

        with st.container(
            border=True,
            key="quick_actions_panel"
        ):

            st.markdown("### Quick Actions")

            st.button(
                "\U0001F4AC Analyse Message",
                key="quick_message",
                use_container_width=True,
                on_click=st.session_state.update,
                kwargs={"selected_page": "Message Analyzer"}
            )

            st.caption(
                "Inspect suspicious messages and embedded links."
            )

            st.markdown("---")

            st.button(
                "\U0001F517 Scan URL",
                key="quick_url",
                use_container_width=True,
                on_click=st.session_state.update,
                kwargs={"selected_page": "URL Scanner"}
            )

            st.caption(
                "Inspect suspicious website addresses."
            )


# --------------------------------------------------
# MESSAGE ANALYZER
# --------------------------------------------------

elif selected_page == "Message Analyzer":

    page_header(
        "Message Threat Analyzer",
        "Inspect suspicious messages for phishing and manipulation patterns."
    )

    st.markdown(
        """
        <div class="info-banner">
            <strong>Message Intelligence</strong>
            <p>
                Analyse SMS, emails and chat messages for
                suspicious language and potentially dangerous links.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    with st.form("message_form"):

        message = st.text_area(
            "Paste suspicious message",
            height=200,
            placeholder="Paste the suspicious SMS, email or WhatsApp message here..."
        )

        message_type = st.selectbox(
            "Message category",
            ["SMS", "Email", "WhatsApp", "Other"]
        )

        share_anonymous_analytics = st.checkbox(
            "Share anonymous scan statistics with the administrator",
            value=False,
            help="Only daily aggregate counts. No messages or URLs are shared."
        )

        submitted = st.form_submit_button(
            "Analyse Message",
            use_container_width=True
        )

    if submitted:

        if not message.strip():
            st.warning("Please enter a message first.")

        else:
            with st.spinner("Analysing message and checking embedded URLs..."):

                result = analyze_input(message)

            if result["success"]:

                message_result = result["message_result"]
                url_results = result["url_results"]
                risk_result = result["risk_result"]

                st.markdown("---")
                st.markdown("## Analysis Results")

                st.caption(f"Message category: {message_type}")

                # Risk overview
                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Risk Score",
                        f'{risk_result["risk_score"]}/100'
                    )

                with col2:
                    st.metric(
                        "Risk Level",
                        risk_result["risk_level"]
                    )

                with col3:
                    st.metric(
                        "Indicators Detected",
                        risk_result["indicator_count"]
                    )

                st.progress(
                    risk_result["risk_score"] / 100
                )

                # Risk explanation
                if risk_result["risk_level"] in ["High", "Critical"]:
                    st.error(
                        "Significant warning indicators detected. "
                        "Treat this message with caution."
                    )

                elif risk_result["risk_level"] == "Medium":
                    st.warning(
                        "Some suspicious indicators were detected. "
                        "Investigate before taking action."
                    )

                elif risk_result["risk_level"] == "Low":
                    st.info(
                        "A small number of warning indicators were detected."
                    )

                else:
                    st.success(
                        "No known suspicious patterns were detected."
                    )

                # Message findings
                st.markdown("### Message Analysis")

                if message_result["indicators"]:

                    for item in message_result["indicators"]:

                        with st.expander(
                            f'{item["name"]} | {item["severity"]}'
                        ):
                            st.write(
                                f'**Category:** {item["category"]}'
                            )
                            st.write(
                                f'**Evidence:** {item["evidence"]}'
                            )
                            st.write(item["description"])

                else:
                    st.info(
                        "No known suspicious message patterns were detected."
                    )
                # Machine Learning Prediction
                st.markdown("### Machine Learning Prediction")

                ml_result = None

                if message_type == "Email" and len(message.split()) <= 30:

                    st.warning(
                        "ML classification withheld: this email is too "
                        "short for our current model to assess reliably."
                    )

                    st.info(
                        "Rule-based and URL analysis remain active. "
                        "An absence of warnings does not guarantee safety."
                    )

                elif message_type == "Email":

                    try:

                        ml_result = predict_saved_message(message)

                        col1, col2 = st.columns(2)

                        with col1:
                            st.metric(
                                "Experimental ML Classification",
                                ml_result["prediction"].title()
                            )

                        with col2:
                            st.metric(
                                "Model Phishing Score",
                                f'{ml_result["phishing_confidence"]:.2%}'
                            )

                        st.warning(
                            "This email-trained model may produce false positives. "
                            "Its prediction is not proof of phishing."
                        )

                    except FileNotFoundError:

                        st.warning(
                            "Trained ML model is unavailable."
                        )

                else:

                    st.info(
                        "ML prediction is currently limited to email analysis. "
                        "Rule-based and URL detection remain active."
                    )

                save_scan(
                    "Message",
                    risk_result,
                    ml_result
                )
                if share_anonymous_analytics:
                    try:
                        record_analytics('Message', risk_result, ml_result)
                    except sqlite3.Error:
                        st.warning("Anonymous statistics could not be saved.")
                # URL findings
                st.markdown("### Embedded URL Analysis")

                if not result["urls_found"]:

                    st.info("No URLs were found inside this message.")

                else:

                    for url_result in url_results:

                        with st.expander(
                            url_result["url"]
                        ):

                            if not url_result["valid"]:
                                st.warning(
                                    url_result["summary"]
                                )
                                continue

                            st.write(
                                f'**Hostname:** {url_result["hostname"]}'
                            )

                            if url_result["indicators"]:

                                for item in url_result["indicators"]:

                                    st.markdown(
                                        f'**{item["severity"]}: '
                                        f'{item["name"]}**'
                                    )

                                    st.write(item["description"])

                            else:
                                st.info(
                                    "No known structural warning indicators "
                                    "were detected."
                                )

                # Combined evidence
                st.markdown("### Complete Security Findings")

                if risk_result["indicators"]:

                    st.dataframe(
                        risk_result["indicators"],
                        use_container_width=True,
                        hide_index=True
                    )

                else:
                    st.info(
                        "There are no warning indicators to display."
                    )
                # Safety Recommendations
                st.markdown("### 🛡️ Safety Recommendations")

                recommendations = generate_recommendations(
                    risk_result,
                    ml_result
                )

                for recommendation in recommendations:
                    st.write(f"• {recommendation}")

                pdf_data = generate_pdf_report(
                    "Message",
                    risk_result,
                    recommendations,
                    ml_result
                )

                st.download_button(
                    "Download PDF Report",
                    data=pdf_data,
                    file_name="CyberGuarder_Message_Report.pdf",
                    mime="application/pdf",
                    on_click="ignore",
                    key="message_pdf"
                )
                # Safety notice
                st.caption(
                    "This preliminary assessment uses rule-based analysis. "
                    "A low score does not guarantee safety, and a warning "
                    "does not prove malicious activity. URLs are inspected "
                    "without being opened."
                )



# --------------------------------------------------
# URL SCANNER
# --------------------------------------------------

elif selected_page == "URL Scanner":

    page_header(
        "Smart URL Scanner",
        "Inspect website addresses for potentially deceptive characteristics."
    )
    
    # Threat Intelligence Feed Controls

    st.markdown("### Threat Intelligence Database")

    if st.button(
        "Refresh Threat Feed",
        use_container_width=True
    ):

        with st.spinner("Downloading latest threat intelligence..."):

            feed, source = get_threat_feed(force_refresh=True)

        if feed is not None:

            st.success(
                f"Threat feed refreshed successfully! "
                f"{len(feed):,} indicators loaded."
            )

            st.caption(f"Source: {source}")

        else:

            st.error(
                f"Unable to refresh threat feed: {source}"
            )

    st.markdown(
        """
        <div class="info-banner">
            <strong>URL Intelligence</strong>
            <p>
                Inspect website addresses for suspicious structures
                and potentially deceptive characteristics.
                URLs are analysed without being opened.
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    with st.form("url_form"):

        url = st.text_input(
            "Website URL",
            placeholder="https://example.com"
        )

        share_anonymous_analytics = st.checkbox(
            "Share anonymous scan statistics with the administrator",
            value=False,
            help="Only daily aggregate counts. No messages or URLs are shared."
        )

        submitted = st.form_submit_button(
            "Scan URL",
            use_container_width=True
        )

    if submitted:

        if not url.strip():

            st.warning("Please enter a URL.")

        else:

            with st.spinner("Analysing URL and checking threat intelligence..."):

                # 1. Structural URL analysis
                url_result = analyze_url(url)

                if url_result["valid"]:

                    # 2. Threat intelligence lookup
                    intelligence_result = check_url_reputation(url)

                    url_result["threat_intelligence"] = intelligence_result

                    # 3. Add known phishing indicator if matched
                    if (
                        intelligence_result["available"]
                        and intelligence_result["matched"]
                    ):

                        url_result["indicators"].append({
                            "name": "Known phishing URL",
                            "severity": "High",
                            "description": (
                                "This URL exactly matches an entry "
                                "in the OpenPhish community feed."
                            )
                        })

                        url_result["indicator_count"] = len(
                            url_result["indicators"]
                        )

            st.markdown("---")
            st.markdown("## URL Scan Results")

            if not url_result["valid"]:

                st.error(url_result["summary"])

            else:

                # 4. Combined risk calculation
                risk_result = calculate_risk(
                    {"indicators": []},
                    [url_result]
                )
                save_scan(
                    "URL",
                    risk_result
                )
                if share_anonymous_analytics:
                    try:
                        record_analytics('URL', risk_result)
                    except sqlite3.Error:
                        st.warning("Anonymous statistics could not be saved.")
                # 5. Risk metrics
                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Risk Score",
                        f'{risk_result["risk_score"]}/100'
                    )

                with col2:
                    st.metric(
                        "Risk Level",
                        risk_result["risk_level"]
                    )

                with col3:
                    st.metric(
                        "Indicators",
                        risk_result["indicator_count"]
                    )

                st.progress(
                    risk_result["risk_score"] / 100
                )

                # 6. Website information
                st.markdown("### Website Information")

                st.write(
                    f'**Hostname:** {url_result["hostname"]}'
                )

                st.write(
                    f'**Protocol:** {url_result["scheme"]}'
                )

                # 7. Threat intelligence results
                st.markdown("### Threat Intelligence")

                intelligence = url_result["threat_intelligence"]

                if not intelligence["available"]:

                    st.warning(
                        "Threat intelligence unavailable: "
                        + intelligence["message"]
                    )

                elif intelligence["matched"]:

                    st.error(
                        "Known phishing URL detected in OpenPhish!"
                    )

                else:

                    st.success(
                        "No exact match found in the OpenPhish feed."
                    )

                if intelligence["source"]:

                    st.caption(
                        "Feed source: " + intelligence["source"]
                    )

                # 8. Risk explanation
                if risk_result["risk_level"] in ["High", "Critical"]:

                    st.error(
                        "Multiple warning indicators detected. "
                        "Avoid interacting with this URL until verified."
                    )

                elif risk_result["risk_level"] == "Medium":

                    st.warning(
                        "Some suspicious characteristics were detected. "
                        "Investigate this URL carefully."
                    )

                elif risk_result["risk_level"] == "Low":

                    st.info(
                        "A small number of warning indicators were detected."
                    )

                else:

                    st.success(
                        "No known structural warning indicators were detected."
                    )

                # 9. Security findings
                st.markdown("### Security Findings")

                if url_result["indicators"]:

                    for item in url_result["indicators"]:

                        with st.expander(
                            f'{item["name"]} | {item["severity"]}'
                        ):

                            st.write(item["description"])

                else:

                    st.info(
                        "No known structural warning indicators were detected."
                    )
                # Safety Recommendations
                st.markdown("### 🛡️ Safety Recommendations")

                recommendations = generate_recommendations(
                    risk_result
                )

                for recommendation in recommendations:
                    st.write(f"• {recommendation}")

                pdf_data = generate_pdf_report(
                    "URL",
                    risk_result,
                    recommendations
                )

                st.download_button(
                    "Download PDF Report",
                    data=pdf_data,
                    file_name="CyberGuarder_URL_Report.pdf",
                    mime="application/pdf",
                    on_click="ignore",
                    key="url_pdf"
                )
                # 10. Disclaimer
                st.caption(
                    "This is a preliminary security assessment. "
                    "A low score or absence from the threat feed "
                    "does not guarantee that a website is safe. "
                    "The submitted URL was not opened or contacted."
                )


# --------------------------------------------------
# SCAN HISTORY
# --------------------------------------------------

elif selected_page == "Scan History":

    page_header(
        "Scan History",
        "Review and manage previous security scans."
    )

    history = get_scan_history()

    st.metric("Total Saved Scans", len(history))

    if history:

        col1, col2 = st.columns(2)

        with col1:
            scan_type = st.selectbox(
                "Filter by Scan Type",
                ["All", "Message", "URL"]
            )

        with col2:
            risk_level = st.selectbox(
                "Filter by Risk Level",
                [
                    "All",
                    "No indicators detected",
                    "Low",
                    "Medium",
                    "High",
                    "Critical"
                ]
            )

        search = st.text_input(
            "Search scan records",
            placeholder="Search by ID, type or risk level..."
        ).strip().lower()

        filtered_history = []

        for scan in history:

            if scan_type != "All":
                if scan["scan_type"] != scan_type:
                    continue

            if risk_level != "All":
                if scan["risk_level"] != risk_level:
                    continue

            searchable = (
                f'{scan["id"]} '
                f'{scan["scan_type"]} '
                f'{scan["risk_level"]} '
                f'{scan["created_at"]}'
            ).lower()

            if search and search not in searchable:
                continue

            filtered_history.append(scan)

        if filtered_history:

            st.dataframe(
                [
                    {
                        "ID": scan["id"],
                        "Date (UTC)": scan["created_at"],
                        "Type": scan["scan_type"],
                        "Risk Score": scan["risk_score"],
                        "Risk Level": scan["risk_level"],
                        "Indicators": scan["indicator_count"],
                        "ML Prediction": scan["ml_prediction"]
                    }
                    for scan in filtered_history
                ],
                use_container_width=True,
                hide_index=True
            )

            st.markdown("---")
            st.markdown("### Manage Scan Records")

            selected_id = st.selectbox(
                "Select Scan ID",
                [
                    scan["id"]
                    for scan in filtered_history
                ]
            )

            confirmed = st.checkbox(
                "Confirm deletion",
                key=f"confirm_delete_{selected_id}"
            )

            if st.button(
                "Delete Selected Scan",
                disabled=not confirmed
            ):

                delete_scan(selected_id)
                st.rerun()

        else:
            st.info("No matching scans found.")

    else:
        st.info("No completed scans yet.")
# --------------------------------------------------
# ABOUT
# --------------------------------------------------

elif selected_page == "About":

    page_header(
        "About CyberGuarder",
        "An intelligent platform for digital threat awareness."
    )

    st.markdown(
        """
        <div class="welcome-card">
            <div>
                <span class="eyebrow">OUR MISSION</span>
                <h2>Detect. Analyse. Protect.</h2>
                <p>
                    CyberGuarder is designed to help users identify
                    suspicious messages, deceptive URLs and potential
                    phishing attacks through explainable security analysis.
                </p>
            </div>
            <div class="welcome-shield">🔐</div>
        </div>
        """,
        unsafe_allow_html=True
    )


    st.markdown("## Cybersecurity and Cybercrime")

    col1, col2 = st.columns(2)

    with col1:
        with st.container(border=True):
            st.markdown("### What is Cybersecurity?")

            st.write(
                "Cybersecurity protects computers, smartphones, "
                "networks and digital information against unauthorized "
                "access, damage and theft."
            )

    with col2:
        with st.container(border=True):
            st.markdown("### What is Cybercrime?")

            st.write(
                "Cybercrime refers to unlawful activities involving "
                "computers, digital devices or the internet. "
                "It includes online fraud, identity theft and "
                "unauthorized access to digital accounts."
            )

    st.markdown("## Common Cyber Threats")

    threats = [
        (
            "Phishing",
            "Deceptive messages and websites designed to steal "
            "personal information."
        ),
        (
            "Digital Payment Fraud",
            "Fraudulent requests intended to trick people into "
            "authorizing payments."
        ),
        (
            "Identity Theft",
            "Misuse of another person's personal information "
            "without permission."
        ),
        (
            "Ransomware",
            "Malicious software that restricts access to files "
            "or systems and demands payment."
        ),
        (
            "Online Impersonation",
            "Fraudsters pretending to represent trusted "
            "organizations, officials or acquaintances."
        ),
        (
            "Cyberbullying",
            "Harassment, intimidation or harmful behaviour "
            "through digital platforms."
        )
    ]

    for index in range(0, len(threats), 2):

        columns = st.columns(2)

        for column, threat in zip(
            columns, threats[index:index + 2]
        ):
            with column:
                with st.container(border=True):
                    st.markdown(f"#### {threat[0]}")
                    st.write(threat[1])

    st.markdown("## Protect Yourself Online")

    col1, col2 = st.columns(2)

    with col1:
        with st.container(border=True):
            st.markdown("### Safe Practices")

            st.markdown(
                "- Use strong, unique passwords.\\n"
                "- Enable multi-factor authentication.\\n"
                "- Keep your devices and apps updated.\\n"
                "- Verify unexpected messages independently.\\n"
                "- Maintain backups of important files."
            )

    with col2:
        with st.container(border=True):
            st.markdown("### What to Avoid")

            st.markdown(
                "- Sharing passwords, PINs or OTPs.\\n"
                "- Opening unexpected links or attachments.\\n"
                "- Installing apps from unknown sources.\\n"
                "- Trusting unrealistic rewards or offers.\\n"
                "- Acting under pressure without verification."
            )

    st.markdown("## Government Cyber Awareness Videos")

    st.caption(
        "Educational resources published by official "
        "Indian government cybersecurity initiatives."
    )

    videos = [
        (
            "Stop, Think, Take Action",
            "Amitabh Bachchan | CyberDost I4C",
            "https://www.youtube.com/watch?v=XozFbjJD-Z8"
        ),
        (
            "Understanding Cyber Fraud",
            "DD Cyber Alert | CyberDost I4C",
            "https://www.youtube.com/watch?v=AqCucPCkOa8"
        ),
        (
            "UPI and Digital Payment Safety",
            "CyberDost I4C",
            "https://www.youtube.com/watch?v=5y60oHPmPE4"
        ),
        (
            "Protecting Your Bank Account",
            "CyberDost I4C",
            "https://www.youtube.com/watch?v=kVJBPFoOAK0"
        )
    ]

    for index in range(0, len(videos), 2):

        columns = st.columns(2)

        for column, video in zip(
            columns, videos[index:index + 2]
        ):
            with column:
                with st.container(border=True):
                    st.markdown(f"#### {video[0]}")
                    st.caption(video[1])

                    st.link_button(
                        "Watch Awareness Video",
                        video[2],
                        use_container_width=True
                    )

    st.markdown("### More Official Resources")

    st.link_button(
        "National Cybercrime Awareness Video Gallery",
        "https://cybercrime.gov.in/Webform/video-category.aspx",
        use_container_width=True
    )

    st.link_button(
        "CERT-In Cybersecurity Awareness Booklets",
        "https://www.cert-in.org.in/AwarenessBooklets.jsp",
        use_container_width=True
    )

    st.link_button(
        "CERT-In Digital Payment Awareness",
        "https://www.cert-in.org.in/s2cMainServlet?pageid=digitalpayment",
        use_container_width=True
    )

    st.divider()

    st.markdown("## Report Cybercrime in India")

    with st.container(border=True):

        st.error("Financial Cyber Fraud Helpline: 1930")

        st.write(
            "If you experience financial cyber fraud, "
            "contact your bank immediately and call 1930. "
            "Preserve relevant messages, screenshots and "
            "transaction references for reporting."
        )

        st.link_button(
            "Report Cybercrime - Official Government Portal",
            "https://cybercrime.gov.in",
            use_container_width=True
        )

        st.caption(
            "National Cyber Crime Reporting Portal, "
            "Ministry of Home Affairs, Government of India."
        )

    st.info(
        "CyberGuarder is an educational cybersecurity project. "
        "It is not affiliated with the Government of India and "
        "does not replace official cybercrime reporting services."
    )

    st.divider()

    st.caption("CyberGuarder | Academic Cybersecurity Project")

    st.markdown("---")

    st.button(
        "Administrator Portal",
        key="open_admin",
        on_click=st.session_state.update,
        kwargs={"selected_page": "Admin Portal"}
    )


elif selected_page == "Admin Portal":

    render_admin_portal()

