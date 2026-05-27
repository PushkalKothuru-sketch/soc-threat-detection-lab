import sqlite3
import os
import random
from datetime import datetime, timedelta
from database import get_db_connection, init_db

# -----------------
# 1. Wazuh/Suricata Detection Rules Templates
# -----------------
RULE_TEMPLATES = [
    {
        "source": "Wazuh",
        "rule_id": "5716",
        "level": 3,
        "description": "sshd: authentication failed.",
        "category": "Authentication",
        "raw_rule": """<rule id="5716" level="3">
  <decoded_as>sshd</decoded_as>
  <description>sshd: authentication failed.</description>
  <group>authentication_failed,syslog,sshd,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "5720",
        "level": 10,
        "description": "sshd: Multiple failed logins (SSH Brute Force).",
        "category": "Authentication",
        "raw_rule": """<rule id="5720" level="10" frequency="6" timeframe="120">
  <if_matched_sid>5716</if_matched_sid>
  <description>sshd: Multiple failed logins (SSH Brute Force).</description>
  <group>authentication_failures,sshd,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "5715",
        "level": 3,
        "description": "sshd: authentication success.",
        "category": "Authentication",
        "raw_rule": """<rule id="5715" level="3">
  <decoded_as>sshd</decoded_as>
  <description>sshd: authentication success.</description>
  <group>authentication_success,syslog,sshd,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "60118",
        "level": 5,
        "description": "Active Directory: User authentication failed (Event ID 4625).",
        "category": "Authentication",
        "raw_rule": """<rule id="60118" level="5">
  <field name="win.system.eventID">^4625$</field>
  <description>Active Directory: User authentication failed (Event ID 4625).</description>
  <group>win_authentication_failed,windows,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "60122",
        "level": 7,
        "description": "Active Directory: Administrative login success (Event ID 4624).",
        "category": "Authentication",
        "raw_rule": """<rule id="60122" level="7">
  <field name="win.system.eventID">^4624$</field>
  <field name="win.eventdata.targetUserName">^Administrator$|^admin$</field>
  <description>Active Directory: Administrative login success.</description>
  <group>win_authentication_success,windows,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "100001",
        "level": 12,
        "description": "Suspicious reverse shell command executed (nc/bash/python).",
        "category": "Privilege Escalation",
        "raw_rule": """<rule id="100001" level="12">
  <decoded_as>syslog</decoded_as>
  <match>nc -lvnp|bash -i &gt;&amp;|python -c .*socket.*connect</match>
  <description>Suspicious reverse shell command executed.</description>
  <group>custom,command_abuse,shell_compromise,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "100002",
        "level": 13,
        "description": "Windows PsExec service creation detected (Event ID 7045 - Potential Lateral Movement).",
        "category": "Lateral Movement",
        "raw_rule": """<rule id="100002" level="13">
  <field name="win.system.eventID">^7045$</field>
  <field name="win.eventdata.serviceName">^PSEXECSVC$</field>
  <description>Windows PsExec service creation detected (Potential Lateral Movement).</description>
  <group>custom,windows,psexec_lateral,</group>
</rule>"""
    },
    {
        "source": "Wazuh",
        "rule_id": "100003",
        "level": 11,
        "description": "Suspicious login attempt outside business hours.",
        "category": "Authentication",
        "raw_rule": """<rule id="100003" level="11">
  <if_matched_group>authentication_success</if_matched_group>
  <time>22:00 - 06:00</time>
  <description>Suspicious login attempt outside business hours.</description>
  <group>custom,anomalous_login,</group>
</rule>"""
    },
    {
        "source": "Suricata",
        "rule_id": "2001219",
        "level": 2,
        "description": "ET SCAN Potential SSH Scan (Nmap Connection Sweep)",
        "category": "Reconnaissance",
        "raw_rule": "alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:\"ET SCAN Potential SSH Scan\"; flow:to_server,established; threshold:type threshold, track by_src, count 5, seconds 60; sid:2001219; rev:3;)"
    },
    {
        "source": "Suricata",
        "rule_id": "2010935",
        "level": 1,
        "description": "ET WEB_SPECIFIC_APPS SQL Injection attempt in URI query string",
        "category": "Web Exploit",
        "raw_rule": "alert http $EXTERNAL_NET any -> $HTTP_SERVERS any (msg:\"ET WEB_SPECIFIC_APPS SQL Injection attempt\"; http.uri; content:\"UNION\"; nocase; content:\"SELECT\"; nocase; sid:2010935; rev:4;)"
    },
    {
        "source": "Suricata",
        "rule_id": "2027568",
        "level": 1,
        "description": "ET ATTACK_RESPONSE Reverse shell outbound network connection",
        "category": "Web Exploit",
        "raw_rule": "alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:\"ET ATTACK_RESPONSE Reverse shell outbound network connection\"; flow:to_server,established; sid:2027568; rev:1;)"
    },
    {
        "source": "Suricata",
        "rule_id": "2003068",
        "level": 3,
        "description": "ET SCAN Nmap OS Detection probe detected",
        "category": "Reconnaissance",
        "raw_rule": "alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:\"ET SCAN Nmap OS Detection probe detected\"; flags:SFUP; dsize:0; sid:2003068; rev:1;)"
    }
]

# -----------------
# 2. Host Agent Configs
# -----------------
AGENTS_DATA = [
    ("srv-win-dc-01", "10.100.10.10", "Windows Server 2022", "Active", "001"),
    ("srv-lnx-web-01", "10.100.10.20", "Ubuntu 22.04 LTS", "Active", "002"),
    ("srv-lnx-db-01", "10.100.10.30", "Ubuntu 20.04 LTS", "Active", "003"),
    ("srv-win-app-01", "10.100.10.40", "Windows Server 2019", "Active", "004"),
    ("srv-lnx-mail-01", "10.100.10.50", "CentOS Stream 9", "Disconnected", "005"),
    ("srv-lnx-vpn-01", "10.100.10.60", "Debian 12", "Active", "006"),
    ("srv-win-hr-12", "10.100.20.15", "Windows 11 Enterprise", "Active", "007"),
    ("srv-lnx-dev-05", "10.100.20.50", "Ubuntu 22.04 LTS", "Active", "008"),
    ("srv-win-finance-02", "10.100.20.25", "Windows 10 Enterprise", "Active", "009"),
    ("srv-lnx-k8s-node1", "10.100.30.11", "Ubuntu 22.04 LTS", "Active", "010")
]

# -----------------
# 3. Docker Infrastructure Status
# -----------------
CONTAINERS_DATA = [
    ("wazuh-manager", "Running", 4.2, 412.5, "1514/tcp, 1515/tcp, 55000/tcp"),
    ("wazuh-indexer", "Running", 8.5, 1850.2, "9200/tcp"),
    ("kibana", "Running", 2.1, 385.0, "5601/tcp"),
    ("suricata", "Running", 12.4, 256.4, "IDS-IPS Interface"),
    ("zeek", "Running", 15.1, 512.0, "Network Sniffer Interface"),
    ("nginx-web-server", "Running", 0.5, 32.1, "80/tcp, 443/tcp")
]

def seed_data():
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Clean tables
    cursor.execute("DELETE FROM agents")
    cursor.execute("DELETE FROM rules")
    cursor.execute("DELETE FROM containers")
    cursor.execute("DELETE FROM alerts")
    cursor.execute("DELETE FROM logs")
    
    # 1. Seed agents
    for hostname, ip, os_name, status, agent_id in AGENTS_DATA:
        last_keepalive = (datetime.now() - timedelta(minutes=random.randint(1, 15))).strftime("%Y-%m-%d %H:%M:%S") if status == "Active" else (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO agents (hostname, ip, os, status, last_keepalive, wazuh_agent_id)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (hostname, ip, os_name, status, last_keepalive, agent_id))
        
    # 2. Seed rules
    for r in RULE_TEMPLATES:
        cursor.execute("""
            INSERT INTO rules (source, rule_id, level, description, category, raw_rule)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (r["source"], r["rule_id"], r["level"], r["description"], r["category"], r["raw_rule"]))
        
    # 3. Seed Docker containers
    for name, status, cpu, mem, ports in CONTAINERS_DATA:
        cursor.execute("""
            INSERT INTO containers (name, status, cpu_usage, mem_usage, ports)
            VALUES (?, ?, ?, ?, ?)
        """, (name, status, cpu, mem, ports))
        
    # 4. Seed Alerts & Logs (Generate historical noise and events)
    print("Generating simulated historical logs and alerts (past 24 hours)...")
    
    now = datetime.now()
    src_ips = ["192.168.1.150", "203.0.113.88", "198.51.100.42", "45.89.230.12"]
    
    # Generate background logs & alerts
    alert_records = []
    log_records = []
    
    # Base activities list to pick from
    common_events = [
        {"source": "Wazuh", "severity": "Low", "rule_id": "5715", "desc": "sshd: authentication success.", "log_src": "auth.log", "msg": "Accepted publickey for root from {} port {} ssh2", "port": 22},
        {"source": "Wazuh", "severity": "Low", "rule_id": "5716", "desc": "sshd: authentication failed.", "log_src": "auth.log", "msg": "Failed password for admin from {} port {} ssh2", "port": 22},
        {"source": "Wazuh", "severity": "Medium", "rule_id": "60118", "desc": "Active Directory: User authentication failed.", "log_src": "syslog", "msg": "An account failed to log on. SubjectName: - TargetUserName: backup_svc, SubStatus: 0xc000006a (invalid password)", "port": 445},
        {"source": "Suricata", "severity": "Medium", "rule_id": "2001219", "desc": "ET SCAN Potential SSH Scan (Nmap Connection Sweep)", "log_src": "eve.json", "msg": "Suricata IDS: Potential SSH Scan match from {} -> host on port 22", "port": 22},
        {"source": "Zeek", "severity": "Low", "rule_id": "ZEEK-CONN", "desc": "Zeek connection audit: standard HTTP request", "log_src": "http.log", "msg": "HTTP Request: GET /index.html - host - response 200", "port": 80},
        {"source": "Zeek", "severity": "Low", "rule_id": "ZEEK-DNS", "desc": "Zeek DNS resolution", "log_src": "dns.log", "msg": "DNS Query: query standard lookup for google.com resolved to 142.250.74.46", "port": 53}
    ]
    
    # Generate alerts and logs distributed over the past 24 hours
    for h in range(24, 0, -1):
        for i in range(random.randint(2, 6)): # logs per hour
            time_offset = now - timedelta(hours=h, minutes=random.randint(1, 59), seconds=random.randint(1, 59))
            timestamp = time_offset.strftime("%Y-%m-%d %H:%M:%S")
            
            event = random.choice(common_events)
            agent = random.choice(AGENTS_DATA)
            src_ip = random.choice(src_ips) if event["rule_id"] in ["5716", "2001219", "60118"] else "10.100.10.20"
            src_port = random.randint(35000, 65000)
            
            # Format message
            raw_msg = event["msg"].replace("{}", src_ip).replace("host", agent[0])
            
            # Add to logs table
            log_records.append((timestamp, agent[0], event["log_src"], raw_msg))
            
            # Decide if it creates an alert (medium, high, critical always create alerts; low creates alerts occasionally)
            is_alert = False
            if event["severity"] in ["Medium", "High", "Critical"]:
                is_alert = True
            elif event["severity"] == "Low" and random.random() < 0.25: # 25% of low events trigger SIEM alerts
                is_alert = True
                
            if is_alert:
                details = f"src_ip={src_ip}, src_port={src_port}, dest_ip={agent[1]}, dest_port={event['port']}, service={event['log_src']}"
                alert_records.append((
                    timestamp,
                    event["source"],
                    event["severity"],
                    event["rule_id"],
                    event["desc"],
                    src_ip,
                    src_port,
                    agent[1],
                    event["port"],
                    details,
                    "Resolved" if h > 6 else "Unresolved" # older alerts are marked as Resolved
                ))
                
    # Insert logs
    cursor.executemany("""
        INSERT INTO logs (timestamp, hostname, log_source, message)
        VALUES (?, ?, ?, ?)
    """, log_records)
    
    # Insert alerts
    cursor.executemany("""
        INSERT INTO alerts (timestamp, source, severity, rule_id, rule_description, src_ip, src_port, dst_ip, dst_port, details, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, alert_records)
    
    # Commit
    conn.commit()
    conn.close()
    print(f"Database seeded successfully with {len(log_records)} logs and {len(alert_records)} security alerts.")

if __name__ == "__main__":
    seed_data()
