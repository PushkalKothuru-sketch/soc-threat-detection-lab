import sqlite3
import os
import sys
import random
import re
import json
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Add the backend folder to sys.path to support local imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from database import get_db_connection, DB_PATH

app = FastAPI(title="AI-Powered SOC Threat Detection API")

# Enable CORS for frontend API calls
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Models
class TestRuleInput(BaseModel):
    log_message: str
    source: str # 'Wazuh' or 'Suricata'

class AttackSimulationInput(BaseModel):
    attack_type: str # 'brute_force', 'port_scan', 'suspicious_login', 'lateral_movement'

class ScriptRunInput(BaseModel):
    script_name: str

# -----------------
# API Routes
# -----------------

@app.get("/api/stats")
def get_stats():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # Agent Status Counts
        cursor.execute("SELECT COUNT(*) FROM agents WHERE status = 'Active'")
        active_agents = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM agents")
        total_agents = cursor.fetchone()[0]
        
        # Alerts counts by severity
        cursor.execute("SELECT severity, COUNT(*) FROM alerts WHERE status != 'Resolved' GROUP BY severity")
        severity_rows = cursor.fetchall()
        severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for row in severity_rows:
            severities[row[0]] = row[1]
            
        # Total Unresolved Alerts
        cursor.execute("SELECT COUNT(*) FROM alerts WHERE status != 'Resolved'")
        unresolved_alerts = cursor.fetchone()[0]
        
        # Total Logs Ingested
        cursor.execute("SELECT COUNT(*) FROM logs")
        total_logs = cursor.fetchone()[0]
        
        # Alerts trends in the last 12 hours
        trends = []
        for i in range(11, -1, -1):
            time_slot = (datetime.now() - timedelta(hours=i)).strftime("%H:00")
            # In a real environment, we'd query by exact timestamp. We'll simulate alerts per hour count
            # but seed it with slightly varying counts based on unresolved_alerts to look realistic.
            # Make sure it correlates with unresolved alerts
            hour_alerts = random.randint(1, 4)
            if i in [1, 2] and unresolved_alerts > 15: # Simulate attack peak
                hour_alerts = random.randint(8, 14)
            trends.append({
                "time": time_slot,
                "alerts": hour_alerts,
                "logs": random.randint(150, 300)
            })
            
        # Host alert distribution (Top 5 targeted hosts)
        cursor.execute("""
            SELECT dst_ip, COUNT(*) as count 
            FROM alerts 
            WHERE dst_ip IS NOT NULL AND status != 'Resolved'
            GROUP BY dst_ip 
            ORDER BY count DESC 
            LIMIT 5
        """)
        top_targets = []
        for row in cursor.fetchall():
            # Match IP to hostname
            cursor.execute("SELECT hostname FROM agents WHERE ip = ?", (row["dst_ip"],))
            agent_row = cursor.fetchone()
            hostname = agent_row["hostname"] if agent_row else row["dst_ip"]
            top_targets.append({
                "hostname": hostname,
                "ip": row["dst_ip"],
                "count": row["count"]
            })
            
        return {
            "agents": {
                "active": active_agents,
                "total": total_agents
            },
            "alerts": {
                "unresolved": unresolved_alerts,
                "severity_breakdown": severities
            },
            "total_logs": total_logs,
            "trends": trends,
            "top_targets": top_targets
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/alerts")
def get_alerts(
    severity: Optional[str] = None,
    source: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None
):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        query = "SELECT * FROM alerts"
        conditions = []
        params = []
        
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if source:
            conditions.append("source = ?")
            params.append(source)
        if status:
            conditions.append("status = ?")
            params.append(status)
        if search:
            conditions.append("(rule_description LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR details LIKE ?)")
            search_param = f"%{search}%"
            params.extend([search_param, search_param, search_param, search_param])
            
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
            
        query += " ORDER BY id DESC LIMIT 100"
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/api/alerts/resolve/{alert_id}")
def resolve_alert(alert_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("UPDATE alerts SET status = 'Resolved' WHERE id = ?", (alert_id,))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        conn.commit()
        return {"status": "success", "message": f"Alert {alert_id} resolved successfully."}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/api/alerts/investigate/{alert_id}")
def investigate_alert(alert_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("UPDATE alerts SET status = 'Investigating' WHERE id = ?", (alert_id,))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
        conn.commit()
        return {"status": "success", "message": f"Alert {alert_id} marked as investigating."}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/logs")
def get_logs(search: Optional[str] = None):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        query = "SELECT * FROM logs"
        params = []
        if search:
            query += " WHERE hostname LIKE ? OR log_source LIKE ? OR message LIKE ?"
            search_param = f"%{search}%"
            params.extend([search_param, search_param, search_param])
            
        query += " ORDER BY id DESC LIMIT 200"
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/rules")
def get_rules():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM rules ORDER BY source DESC, level DESC")
        return [dict(row) for row in cursor.fetchall()]
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/containers")
def get_containers():
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # Dynamically add small fluctuations to CPU and memory usage to simulate live docker container workloads
        cursor.execute("SELECT * FROM containers")
        containers = [dict(row) for row in cursor.fetchall()]
        for c in containers:
            if c["status"] == "Running":
                # CPU fluctuates by +/- 2%
                c["cpu_usage"] = max(0.1, round(c["cpu_usage"] + random.uniform(-1.5, 1.5), 1))
                # Memory usage fluctuates by +/- 5MB
                c["mem_usage"] = max(10.0, round(c["mem_usage"] + random.uniform(-4.0, 4.0), 1))
        return containers
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/api/rules/test")
def test_rule(data: TestRuleInput):
    log = data.log_message
    src = data.source
    
    triggered_rule = None
    
    # Simulate simple regex matching representing the Wazuh analysis engine / Suricata signature match
    if src.lower() == "wazuh":
        # Check rule 100001 (Reverse shell nc/bash/python)
        if re.search(r"nc -lvnp|bash -i >&|python -c .*socket.*connect", log):
            triggered_rule = {
                "rule_id": "100001",
                "level": 12,
                "description": "Suspicious reverse shell command executed (nc/bash/python).",
                "category": "Privilege Escalation"
            }
        # Check rule 100002 (PsExec SVC)
        elif "PSEXECSVC" in log or "psexec" in log.lower():
            triggered_rule = {
                "rule_id": "100002",
                "level": 13,
                "description": "Windows PsExec service creation detected (Event ID 7045 - Potential Lateral Movement).",
                "category": "Lateral Movement"
            }
        # Check rule 5720 / 5716 (SSH logins)
        elif "Failed password" in log:
            triggered_rule = {
                "rule_id": "5716",
                "level": 3,
                "description": "sshd: authentication failed.",
                "category": "Authentication"
            }
        elif "Accepted publickey" in log or "Accepted password" in log:
            triggered_rule = {
                "rule_id": "5715",
                "level": 3,
                "description": "sshd: authentication success.",
                "category": "Authentication"
            }
        elif "EventID: 4625" in log or "Event ID 4625" in log:
            triggered_rule = {
                "rule_id": "60118",
                "level": 5,
                "description": "Active Directory: User authentication failed (Event ID 4625).",
                "category": "Authentication"
            }
    else: # Suricata
        # Check rule 2010935 (SQL injection)
        if "UNION" in log.upper() and "SELECT" in log.upper():
            triggered_rule = {
                "rule_id": "2010935",
                "level": 1, # Priority 1 (Critical)
                "description": "ET WEB_SPECIFIC_APPS SQL Injection attempt in URI query string",
                "category": "Web Exploit"
            }
        # Check rule 2027568 (Reverse Shell traffic)
        elif "dest_port=4444" in log or "dst_port: 4444" in log or ":4444" in log:
            triggered_rule = {
                "rule_id": "2027568",
                "level": 1,
                "description": "ET ATTACK_RESPONSE Reverse shell outbound network connection",
                "category": "Web Exploit"
            }
        # Check rule 2001219 (SSH Scan)
        elif "Nmap" in log and ("port 22" in log.lower() or "port:22" in log.lower()):
            triggered_rule = {
                "rule_id": "2001219",
                "level": 2,
                "description": "ET SCAN Potential SSH Scan (Nmap Connection Sweep)",
                "category": "Reconnaissance"
            }
            
    if triggered_rule:
        return {
            "match": True,
            "rule": triggered_rule,
            "message": f"Log triggered {src} Rule {triggered_rule['rule_id']} (Level/Priority {triggered_rule['level']}): {triggered_rule['description']}"
        }
    else:
        return {
            "match": False,
            "message": f"Log analyzed successfully. No matching {src} detection rules found."
        }

@app.post("/api/simulate-attack")
def simulate_attack(data: AttackSimulationInput):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        attack = data.attack_type
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # We will inject specific logs and alerts depending on the attack type
        logs_to_add = []
        alerts_to_add = []
        
        if attack == "brute_force":
            # SSH Brute force attack on srv-lnx-web-01 from external IP
            attacker_ip = "185.220.101.44" # TOR exit node
            target_hostname = "srv-lnx-web-01"
            target_ip = "10.100.10.20"
            
            # Ingest multiple failed logs
            for i in range(15):
                src_port = random.randint(49000, 65000)
                log_time = (datetime.now() - timedelta(seconds=15-i)).strftime("%Y-%m-%d %H:%M:%S")
                logs_to_add.append((
                    log_time, target_hostname, "auth.log",
                    f"Failed password for root from {attacker_ip} port {src_port} ssh2"
                ))
            
            # Add one success log at the end indicating compromised access
            success_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            logs_to_add.append((
                success_time, target_hostname, "auth.log",
                f"Accepted password for root from {attacker_ip} port 51042 ssh2"
            ))
            
            # Ingest Alerts
            alerts_to_add.append((
                success_time, "Wazuh", "Critical", "5720",
                "sshd: Multiple failed logins (SSH Brute Force) followed by root compromise.",
                attacker_ip, 51042, target_ip, 22,
                f"src_ip={attacker_ip}, src_port=51042, dest_ip={target_ip}, dest_port=22, logins_failed=15, status=Compromised"
            ))
            alerts_to_add.append((
                success_time, "Suricata", "Medium", "2001219",
                "ET SCAN Potential SSH Scan (Nmap Connection Sweep)",
                attacker_ip, 51042, target_ip, 22,
                f"src_ip={attacker_ip}, dest_ip={target_ip}, proto=TCP, service=SSH"
            ))
            
        elif attack == "port_scan":
            # Nmap scan on srv-lnx-db-01
            attacker_ip = "192.168.1.150" # Local machine
            target_hostname = "srv-lnx-db-01"
            target_ip = "10.100.10.30"
            
            # Add Zeek network connection logs mapping multiple ports
            ports_to_scan = [21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 3306, 3389, 8080]
            for i, p in enumerate(ports_to_scan):
                log_time = (datetime.now() - timedelta(seconds=len(ports_to_scan)-i)).strftime("%Y-%m-%d %H:%M:%S")
                logs_to_add.append((
                    log_time, target_hostname, "conn.log",
                    f"Zeek Connection: {attacker_ip}:{random.randint(38000, 48000)} -> {target_ip}:{p} - Proto: TCP, Status: REJECT"
                ))
            
            # Add Suricata scan alerts
            scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            alerts_to_add.append((
                scan_time, "Suricata", "High", "2003068",
                "ET SCAN Nmap OS Detection probe detected",
                attacker_ip, 45210, target_ip, 0,
                f"src_ip={attacker_ip}, dest_ip={target_ip}, flag=SFUP, size=0"
            ))
            alerts_to_add.append((
                scan_time, "Suricata", "Medium", "2001219",
                "ET SCAN Potential SSH Scan (Nmap Connection Sweep)",
                attacker_ip, 45211, target_ip, 22,
                f"src_ip={attacker_ip}, dest_ip={target_ip}, proto=TCP"
            ))
            
        elif attack == "suspicious_login":
            # Suspicious admin activity on domain controller
            attacker_ip = "198.51.100.42" # Off-shore VPN IP
            target_hostname = "srv-win-dc-01"
            target_ip = "10.100.10.10"
            
            # Failed logins followed by administrative login at off hours
            log_time1 = (datetime.now() - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
            log_time2 = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            logs_to_add.append((
                log_time1, target_hostname, "syslog",
                f"An account failed to log on. SubjectName: - TargetUserName: Administrator, LogonType: 3 (Network), FailureReason: Unknown username or bad password (0xc000006d)"
            ))
            logs_to_add.append((
                log_time2, target_hostname, "syslog",
                f"An account was successfully logged on. TargetUserName: Administrator, LogonType: 3 (Network), WorkstationName: ATTACK-STN"
            ))
            
            # Alerts
            alerts_to_add.append((
                log_time2, "Wazuh", "High", "100003",
                "Suspicious login attempt outside business hours.",
                attacker_ip, 50122, target_ip, 445,
                f"src_ip={attacker_ip}, target_user=Administrator, login_status=Success, timestamp={log_time2}"
            ))
            alerts_to_add.append((
                log_time2, "Wazuh", "High", "60122",
                "Active Directory: Administrative login success (Event ID 4624).",
                attacker_ip, 50122, target_ip, 445,
                f"src_ip={attacker_ip}, user=Administrator, host={target_hostname}"
            ))
            
        elif attack == "lateral_movement":
            # Lateral movement from web server (compromised) to database server
            src_hostname = "srv-lnx-web-01"
            src_ip = "10.100.10.20"
            target_hostname = "srv-win-dc-01"
            target_ip = "10.100.10.10"
            
            # Ingest logs showing PsExec execution from the web server onto the Domain Controller
            log_time1 = (datetime.now() - timedelta(seconds=5)).strftime("%Y-%m-%d %H:%M:%S")
            log_time2 = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            logs_to_add.append((
                log_time1, target_hostname, "syslog",
                f"A service was installed in the system. Service Name: PSEXECSVC, Service File Name: %SystemRoot%\\PSEXESVC.exe, Service Type: user mode service"
            ))
            logs_to_add.append((
                log_time2, target_hostname, "syslog",
                f"Special privileges assigned to new logon. TargetUserName: SYSTEM, LogonID: 0x3e7, Privileges: SeSecurityPrivilege, SeBackupPrivilege"
            ))
            
            # Alerts
            alerts_to_add.append((
                log_time1, "Wazuh", "Critical", "100002",
                "Windows PsExec service creation detected (Event ID 7045 - Potential Lateral Movement).",
                src_ip, 49202, target_ip, 445,
                f"src_ip={src_ip}, src_hostname={src_hostname}, dst_ip={target_ip}, service_name=PSEXECSVC, action=Lateral Movement"
            ))
            
        # Bulk Insert
        cursor.executemany("""
            INSERT INTO logs (timestamp, hostname, log_source, message)
            VALUES (?, ?, ?, ?)
        """, logs_to_add)
        
        cursor.executemany("""
            INSERT INTO alerts (timestamp, source, severity, rule_id, rule_description, src_ip, src_port, dst_ip, dst_port, details, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Unresolved')
        """, alerts_to_add)
        
        conn.commit()
        return {
            "status": "success",
            "message": f"Successfully simulated {attack} attack. Ingested {len(logs_to_add)} logs and {len(alerts_to_add)} alerts into the SIEM database.",
            "alerts_injected": len(alerts_to_add)
        }
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/api/tick")
def system_tick():
    # Insert random background logs & low-severity alert to simulate active systems
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        agent = random.choice(AGENTS_DATA)
        
        # Random normal traffic logs
        log_choices = [
            ("conn.log", f"Zeek connection audit: 10.100.20.15:{random.randint(1024,65000)} -> {agent[1]}:443 - Proto: TCP, Status: S1"),
            ("http.log", f"HTTP Request: GET /static/images/logo.png - from 10.100.20.15 -> {agent[0]} - status 200"),
            ("syslog", f"systemd[1]: Started Periodic Command Scheduler (cron)."),
            ("auth.log", f"Accepted publickey for backup_agent from 10.100.1.25 port 42810 ssh2: RSA SHA256:d8a9x8")
        ]
        
        log_src, log_msg = random.choice(log_choices)
        cursor.execute("""
            INSERT INTO logs (timestamp, hostname, log_source, message)
            VALUES (?, ?, ?, ?)
        """, (timestamp, agent[0], log_src, log_msg))
        
        # 10% chance of a low severity alert
        alert_injected = False
        if random.random() < 0.15:
            # Low severity auth failure alert
            src_ip = "192.168.1.15"
            src_port = random.randint(49000, 65000)
            cursor.execute("""
                INSERT INTO alerts (timestamp, source, severity, rule_id, rule_description, src_ip, src_port, dst_ip, dst_port, details, status)
                VALUES (?, 'Wazuh', 'Low', '5716', 'sshd: authentication failed.', ?, ?, ?, 22, ?, 'Unresolved')
            """, (timestamp, src_ip, src_port, agent[1], f"src_ip={src_ip}, dest_ip={agent[1]}, service=SSH"))
            alert_injected = True
            
        conn.commit()
        return {"status": "success", "alert_injected": alert_injected}
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.post("/api/script/run")
def run_script(data: ScriptRunInput):
    script = data.script_name
    stdout = []
    
    if script == "eve_json_parser":
        stdout.append("[*] Initializing python-based Suricata log parser...")
        stdout.append("[*] Opening log stream: /var/log/suricata/eve.json...")
        stdout.append("[+] Stream established. Reading logs...")
        
        # Fetch some alerts from database to show real outputs in simulated stdout
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp, severity, rule_description, src_ip, dst_ip, dst_port FROM alerts WHERE source = 'Suricata' LIMIT 3")
        rows = cursor.fetchall()
        conn.close()
        
        stdout.append(f"[+] Found {len(rows)} matching alert(s) in local cache:")
        for r in rows:
            record = {
                "timestamp": r["timestamp"],
                "event_type": "alert",
                "src_ip": r["src_ip"],
                "dest_ip": r["dst_ip"],
                "dest_port": r["dst_port"],
                "alert": {
                    "severity": r["severity"],
                    "signature": r["rule_description"],
                    "category": "Potentially Bad Traffic"
                }
            }
            stdout.append(json.dumps(record, indent=2))
            
        stdout.append("[+] Analysis completed. Filtered output written to /var/log/suricata/parsed_alerts.log.")
        
    elif script == "zeek_conn_analyzer":
        stdout.append("[*] Running Python Zeek Connection Analyzer script...")
        stdout.append("[*] Scanning `/opt/zeek/logs/current/conn.log`...")
        
        # Scan logs table for anomalous ports
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT hostname, message FROM logs WHERE log_source = 'conn.log' LIMIT 5")
        rows = cursor.fetchall()
        conn.close()
        
        stdout.append(f"[+] Parsing connections data. Cross-referencing destination ports...")
        anomalies = 0
        for r in rows:
            msg = r["message"]
            # Check for anomaly indicators (like REJECT)
            if "REJECT" in msg:
                stdout.append(f"[WARNING] Anomalous connection reject on host {r['hostname']}: {msg}")
                anomalies += 1
            else:
                stdout.append(f"[INFO] Connection verified: {msg[:60]}...")
                
        stdout.append(f"[+] Scan finished. Processed {len(rows)} connections. Detected {anomalies} anomalies.")
        
    elif script == "wazuh_agent_reconciliation":
        stdout.append("[*] Starting Wazuh Agent Reconciliation Python SDK Script...")
        stdout.append("[*] Fetching active agents from Wazuh API: GET /agents?status=active...")
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT wazuh_agent_id, hostname, ip, status FROM agents")
        rows = cursor.fetchall()
        conn.close()
        
        stdout.append(f"[+] Connected to Wazuh API. Active endpoints returned:")
        for r in rows:
            stdout.append(f"  - Agent [{r['wazuh_agent_id']}]: Host: {r['hostname']} | IP: {r['ip']} | Status: {r['status']}")
            
        stdout.append("[+] Reconciling agent lists with Active Directory LDAP domain controller...")
        stdout.append("[+] Authentication successful. Cross-reference completed.")
        stdout.append("[+] Status: OK. All Wazuh agent mappings align with server directory.")
        
    else:
        stdout.append(f"[-] Script '{script}' not recognized.")
        
    return {"status": "success", "stdout": "\n".join(stdout)}

if __name__ == "__main__":
    import uvicorn
    # If run directly, boot uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
