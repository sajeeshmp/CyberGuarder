import sqlite3
import json

from pathlib import Path
from contextlib import closing


BASE_DIR = Path(__file__).resolve().parent

DB_PATH = BASE_DIR / "cyberguard.db"
SCHEMA_PATH = BASE_DIR / "schema.sql"


def initialize_database():

    with closing(sqlite3.connect(DB_PATH)) as connection:

        connection.executescript(
            SCHEMA_PATH.read_text(encoding="utf-8")
        )

    return DB_PATH


def save_scan(scan_type, risk_result, ml_result=None):

    initialize_database()

    indicators = [
        {
            "source": item.get("source"),
            "name": item.get("name"),
            "severity": item.get("severity")
        }
        for item in risk_result["indicators"]
    ]

    ml_result = ml_result or {}

    with closing(sqlite3.connect(DB_PATH)) as connection:

        with connection:

            cursor = connection.execute(
                """
                INSERT INTO scan_history (
                    scan_type,
                    risk_score,
                    risk_level,
                    indicator_count,
                    indicators_json,
                    ml_prediction,
                    ml_phishing_score
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_type,
                    risk_result["risk_score"],
                    risk_result["risk_level"],
                    risk_result["indicator_count"],
                    json.dumps(indicators),
                    ml_result.get("prediction"),
                    ml_result.get("phishing_confidence")
                )
            )

            return cursor.lastrowid


def get_scan_history():

    initialize_database()

    with closing(sqlite3.connect(DB_PATH)) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT * FROM scan_history
            ORDER BY id DESC
            """
        ).fetchall()

        return [dict(row) for row in rows]


def delete_scan(scan_id):

    initialize_database()

    with closing(sqlite3.connect(DB_PATH)) as connection:

        with connection:

            connection.execute(
                "DELETE FROM scan_history WHERE id = ?",
                (scan_id,)
            )