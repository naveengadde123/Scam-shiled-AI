import os
import hashlib
import json
import mysql.connector


def get_connection():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "scamshield_user"),
        password=os.environ["DB_PASSWORD"],
        database=os.getenv("DB_NAME", "scamshield_ai"),
        connection_timeout=10,
        use_pure=True,
    )


def save_detection(message, source, result):
    message_hash = hashlib.sha256(message.encode("utf-8")).hexdigest()
    sql = """
        INSERT INTO detection_history
        (message_source, message_hash, prediction, scam_category,
         spam_score, risk_score, risk_level, suspicious_urls,
         detected_indicators, recommended_action)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
    params = (
        source,
        message_hash,
        result.get("prediction"),
        result.get("scam_category"),
        result.get("spam_score"),
        result.get("risk_score"),
        result.get("risk_level"),
        json.dumps(result.get("suspicious_urls", [])),
        json.dumps(result.get("detected_indicators", [])),
        result.get("recommended_action"),
    )
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor()
        cursor.execute(sql, params)
        connection.commit()
        return cursor.lastrowid
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()


def get_detection_history(limit=50):
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            """
            SELECT detection_id, message_source, prediction, scam_category,
                   spam_score, risk_score, risk_level, created_at
            FROM detection_history
            ORDER BY detection_id DESC
            LIMIT %s
            """,
            (limit,),
        )
        return cursor.fetchall()
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()


def get_analytics():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT COUNT(*) AS total FROM detection_history")
        total = cursor.fetchone()["total"]
        cursor.execute(
            "SELECT risk_level, COUNT(*) AS cnt FROM detection_history GROUP BY risk_level"
        )
        risk = cursor.fetchall()
        cursor.execute(
            "SELECT scam_category, COUNT(*) AS cnt FROM detection_history GROUP BY scam_category ORDER BY cnt DESC"
        )
        categories = cursor.fetchall()
        return {"total": total, "risk": risk, "categories": categories}
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    connection = None
    cursor = None
    try:
        print("=" * 45)
        print("ScamShield AI - MySQL Connection Test")
        print("=" * 45)
        print("Host:", os.getenv("DB_HOST", "127.0.0.1"))
        print("Port:", os.getenv("DB_PORT", "3306"))
        print("User:", os.getenv("DB_USER", "scamshield_user"))
        print("Database:", os.getenv("DB_NAME", "scamshield_ai"))
        print("\nConnecting to MySQL...")
        connection = get_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT DATABASE()")
        print("\nMySQL connection successful!")
        print("Connected database:", cursor.fetchone()[0])
        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()
        print("\nAvailable tables:")
        for table in tables:
            print(table[0])
        if ("detection_history",) in tables:
            cursor.execute("SELECT COUNT(*) FROM detection_history")
            print("\nDetection history table verified!")
            print("Total records:", cursor.fetchone()[0])
        else:
            print("Detection history table not found.")
    except KeyError as error:
        print("Missing environment variable:", error)
    except mysql.connector.Error as error:
        print("\nDatabase connection failed:", error)
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None:
            connection.close()
            print("\nDatabase connection closed.")