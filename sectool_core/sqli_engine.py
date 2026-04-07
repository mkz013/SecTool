# sectool_core/sqli_engine.py
import re

class SqliEngine:
    def __init__(self):
        # Common database error signatures
        self.db_errors = {
            "MySQL": [r"SQL syntax.*MySQL", r"Warning.*mysql_.*", r"valid MySQL result", r"MySqlClient\."],
            "PostgreSQL": [r"PostgreSQL.*ERROR", r"Warning.*\Wpg_.*", r"valid PostgreSQL result", r"Npgsql\."],
            "MSSQL": [r"Driver.* SQL[\-\_\ ]*Server", r"OLE DB.* SQL Server", r"SQLServer JDBC Driver", r"System\.Data\.SqlClient\."],
            "Oracle": [r"ORA-[0-9][0-9][0-9][0-9]", r"Oracle error", r"Oracle.*Driver"]
        }

    def analyze(self, request, response):
        body = response.get('body', '')
        vulnerable = False
        db_type = "Unknown"
        matched_errors = []

        if not body:
            return {"vulnerable": False}

        for db, patterns in self.db_errors.items():
            for pattern in patterns:
                match = re.search(pattern, body, re.IGNORECASE)
                if match:
                    vulnerable = True
                    db_type = db
                    matched_errors.append(match.group(0))

        return {
            "vulnerable": vulnerable,
            "db_type": db_type,
            "confidence": "high" if vulnerable else "low",
            "error_messages": matched_errors
        }