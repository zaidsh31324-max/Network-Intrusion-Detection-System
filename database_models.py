"""
Database CRUD & Model Abstraction Module
Provides safe, parameterized SQLite operations for prediction records and dashboard metrics.
"""
import json
import sqlite3
from datetime import datetime
from typing import List, Dict, Any, Optional
from backend.database.database import get_db_connection


class PredictionModel:
    """Manages database operations for individual and batch prediction logs."""

    @staticmethod
    def insert_prediction(data: Dict[str, Any]) -> int:
        """Insert a single prediction record into SQLite database."""
        conn = get_db_connection()
        cursor = conn.cursor()

        timestamp = data.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        source_ip = data.get("source_ip", "192.168.1.100")
        dest_ip = data.get("destination_ip", "10.0.0.1")
        protocol = str(data.get("protocol_type", "tcp")).upper()
        service = str(data.get("service", "http"))
        flag = str(data.get("flag", "SF"))
        src_bytes = int(data.get("src_bytes", 0))
        dst_bytes = int(data.get("dst_bytes", 0))
        count = int(data.get("count", 1))
        prediction = data.get("prediction", "Normal")
        attack_type = data.get("attack_type", "Normal")
        confidence = float(data.get("confidence", 0.0))
        risk_level = data.get("risk_level", "LOW")
        raw_features = json.dumps(data)

        cursor.execute("""
            INSERT INTO predictions (
                timestamp, source_ip, destination_ip, protocol, service, flag,
                src_bytes, dst_bytes, count, prediction, attack_type, confidence, risk_level, raw_features
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, source_ip, dest_ip, protocol, service, flag,
            src_bytes, dst_bytes, count, prediction, attack_type, confidence, risk_level, raw_features
        ))

        conn.commit()
        record_id = cursor.lastrowid
        conn.close()
        return record_id

    @staticmethod
    def get_all(limit: int = 100, offset: int = 0, search: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve recent prediction history with optional search query."""
        conn = get_db_connection()
        cursor = conn.cursor()

        if search:
            query = """
                SELECT * FROM predictions 
                WHERE prediction LIKE ? OR attack_type LIKE ? OR source_ip LIKE ? OR destination_ip LIKE ? OR protocol LIKE ?
                ORDER BY id DESC LIMIT ? OFFSET ?
            """
            term = f"%{search}%"
            cursor.execute(query, (term, term, term, term, term, limit, offset))
        else:
            query = "SELECT * FROM predictions ORDER BY id DESC LIMIT ? OFFSET ?"
            cursor.execute(query, (limit, offset))

        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]

    @staticmethod
    def get_by_id(record_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a specific prediction record by primary ID."""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM predictions WHERE id = ?", (record_id,))
        row = cursor.fetchone()
        conn.close()
        return dict(row) if row else None

    @staticmethod
    def delete_by_id(record_id: int) -> bool:
        """Delete a prediction record by ID."""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM predictions WHERE id = ?", (record_id,))
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected > 0

    @staticmethod
    def clear_all() -> int:
        """Delete all prediction records."""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM predictions")
        conn.commit()
        affected = cursor.rowcount
        conn.close()
        return affected

    @staticmethod
    def get_statistics() -> Dict[str, Any]:
        """Aggregate statistical metrics for the dashboard."""
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM predictions")
        total_traffic = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM predictions WHERE prediction = 'Normal'")
        normal_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM predictions WHERE prediction = 'Intrusion'")
        intrusion_count = cursor.fetchone()[0]

        cursor.execute("SELECT attack_type, COUNT(*) as count FROM predictions WHERE prediction = 'Intrusion' GROUP BY attack_type")
        attack_rows = cursor.fetchall()
        attack_distribution = {row['attack_type']: row['count'] for row in attack_rows}

        cursor.execute("SELECT risk_level, COUNT(*) as count FROM predictions GROUP BY risk_level")
        risk_rows = cursor.fetchall()
        risk_distribution = {row['risk_level']: row['count'] for row in risk_rows}

        cursor.execute("SELECT protocol, COUNT(*) as count FROM predictions GROUP BY protocol")
        proto_rows = cursor.fetchall()
        protocol_distribution = {row['protocol']: row['count'] for row in proto_rows}

        # Calculate intrusion rate percentage
        intrusion_rate = round((intrusion_count / total_traffic * 100), 2) if total_traffic > 0 else 0.0

        conn.close()
        return {
            "total_traffic": total_traffic,
            "normal_count": normal_count,
            "intrusion_count": intrusion_count,
            "intrusion_rate": intrusion_rate,
            "attack_distribution": attack_distribution,
            "risk_distribution": risk_distribution,
            "protocol_distribution": protocol_distribution
        }
