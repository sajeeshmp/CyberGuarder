CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    scan_type TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level TEXT NOT NULL,
    indicator_count INTEGER NOT NULL,
    indicators_json TEXT NOT NULL DEFAULT '[]',
    ml_prediction TEXT,
    ml_phishing_score REAL
);