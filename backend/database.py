import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "soc_lab.db")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Create agents (Wazuh-monitored endpoints)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS agents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL UNIQUE,
            ip TEXT NOT NULL,
            os TEXT NOT NULL,                  -- 'Ubuntu 22.04', 'Windows Server 2022', etc.
            status TEXT NOT NULL DEFAULT 'Disconnected', -- 'Active', 'Disconnected'
            last_keepalive TEXT,               -- YYYY-MM-DD HH:MM:SS
            wazuh_agent_id TEXT UNIQUE NOT NULL
        )
    """)
    
    # 2. Create alerts (Ingested SIEM security alerts)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,           -- YYYY-MM-DD HH:MM:SS
            source TEXT NOT NULL,              -- 'Wazuh', 'Suricata', 'Zeek'
            severity TEXT NOT NULL,            -- 'Critical', 'High', 'Medium', 'Low'
            rule_id TEXT NOT NULL,
            rule_description TEXT NOT NULL,
            src_ip TEXT,
            src_port INTEGER,
            dst_ip TEXT,
            dst_port INTEGER,
            details TEXT,                      -- JSON details or key values
            status TEXT NOT NULL DEFAULT 'Unresolved' -- 'Unresolved', 'Investigating', 'Resolved'
        )
    """)
    
    # 3. Create rules (Detection rules configuration)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,              -- 'Wazuh', 'Suricata'
            rule_id TEXT NOT NULL UNIQUE,
            level INTEGER,                     -- Wazuh Level (e.g. 3-15) or Suricata Priority (1-3)
            description TEXT NOT NULL,
            category TEXT NOT NULL,            -- 'Authentication', 'Reconnaissance', 'Web Exploit', 'Privilege Escalation', 'Lateral Movement'
            raw_rule TEXT NOT NULL             -- XML for Wazuh, Signature string for Suricata
        )
    """)
    
    # 4. Create logs (Raw log collector for threat hunting explorer)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,           -- YYYY-MM-DD HH:MM:SS
            hostname TEXT NOT NULL,
            log_source TEXT NOT NULL,          -- 'auth.log', 'syslog', 'eve.json', 'conn.log', 'dns.log', 'http.log'
            message TEXT NOT NULL
        )
    """)
    
    # 5. Create containers (Simulated Docker container services)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS containers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,         -- 'wazuh-manager', 'wazuh-indexer', 'kibana', 'suricata', 'zeek', 'nginx-web'
            status TEXT NOT NULL,              -- 'Running', 'Paused', 'Stopped'
            cpu_usage REAL NOT NULL DEFAULT 0.0,
            mem_usage REAL NOT NULL DEFAULT 0.0, -- MBs or %
            ports TEXT NOT NULL
        )
    """)
    
    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("Database initialized successfully at:", DB_PATH)
