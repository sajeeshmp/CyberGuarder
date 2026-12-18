import sqlite3

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing


ADMIN_DB_PATH = (
    Path(__file__).resolve().parent
    / "admin.db"
)


def initialize_admin_database():

    with closing(
        sqlite3.connect(ADMIN_DB_PATH)
    ) as connection:

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS daily_analytics (
                date TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                total_scans INTEGER NOT NULL DEFAULT 0,
                flagged_scans INTEGER NOT NULL DEFAULT 0,
                high_risk_scans INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (date, scan_type)
            );

            CREATE TABLE IF NOT EXISTS website_settings (
                name TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            INSERT OR IGNORE INTO website_settings
            VALUES ('maintenance_mode', '0');
        """)

    return ADMIN_DB_PATH


def record_analytics(scan_type, risk_result, ml_result=None):

    initialize_admin_database()

    today = datetime.now(timezone.utc).date().isoformat()

    ml_result = ml_result or {}

    flagged = int(
        risk_result["risk_score"] > 0
        or ml_result.get("prediction") == "phishing"
    )

    high_risk = int(
        risk_result["risk_level"] in ["High", "Critical"]
    )

    with closing(
        sqlite3.connect(ADMIN_DB_PATH)
    ) as connection:

        with connection:

            connection.execute(
                """
                INSERT INTO daily_analytics (
                    date,
                    scan_type,
                    total_scans,
                    flagged_scans,
                    high_risk_scans
                )
                VALUES (?, ?, 1, ?, ?)

                ON CONFLICT(date, scan_type)
                DO UPDATE SET
                    total_scans = total_scans + 1,
                    flagged_scans =
                        flagged_scans + excluded.flagged_scans,
                    high_risk_scans =
                        high_risk_scans + excluded.high_risk_scans
                """,
                (
                    today,
                    scan_type,
                    flagged,
                    high_risk
                )
            )


def get_admin_analytics():

    initialize_admin_database()

    with closing(
        sqlite3.connect(ADMIN_DB_PATH)
    ) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM daily_analytics
            ORDER BY date DESC
            """
        ).fetchall()

        return [dict(row) for row in rows]


def get_maintenance_mode():

    initialize_admin_database()

    with closing(
        sqlite3.connect(ADMIN_DB_PATH)
    ) as connection:

        row = connection.execute(
            """
            SELECT value
            FROM website_settings
            WHERE name = 'maintenance_mode'
            """
        ).fetchone()

        return row[0] == "1"


def set_maintenance_mode(enabled):

    initialize_admin_database()

    with closing(
        sqlite3.connect(ADMIN_DB_PATH)
    ) as connection:

        with connection:

            connection.execute(
                """
                UPDATE website_settings
                SET value = ?
                WHERE name = 'maintenance_mode'
                """,
                ("1" if enabled else "0",)
            )