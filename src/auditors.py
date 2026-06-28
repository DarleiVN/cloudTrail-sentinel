from collections import deque, defaultdict
from datetime import timedelta
from rich.console import Console
from rich.table import Table

console = Console()
BRUTE_FORCE_WINDOW_SIZE = 5
BRUTE_FORCE_TIME_LIMIT = timedelta(minutes=5)


SAFE_BASELINE = {
    "privilege_escalation": {
        "usuarios_autorizados": ["cloudtrail-sentinel-reader"],
        "motivo": "Setup de infraestrutura programática isolada do portfólio técnico."
    }
}

def detect_brute_force(events):
    alerts = []
    login_events = [e for e in events if e["EventName"] == "ConsoleLogin"]
    login_events.sort(key=lambda x: x["EventTime"])
    windows = defaultdict(lambda: deque(maxlen=BRUTE_FORCE_WINDOW_SIZE))

    for event in login_events:
        username = event["Username"]
        windows[username].append(event)
        window = windows[username]

        if len(window) < BRUTE_FORCE_WINDOW_SIZE:
            continue

        first_time = window[0]["EventTime"]
        last_time = window[-1]["EventTime"]
        
        if (last_time - first_time) < BRUTE_FORCE_TIME_LIMIT:
            prev_failed = all(e["CloudTrailEvent"].get("responseElements", {}).get("ConsoleLogin") == "Failure" for e in list(window)[:-1])
            success = window[-1]["CloudTrailEvent"].get("responseElements", {}).get("ConsoleLogin") == "Success"
            
            if prev_failed and success:
                alerts.append({
                    "rule": "brute_force", "severity": "Alta", "username": username,
                    "source_ip": event["CloudTrailEvent"].get("sourceIPAddress", "0.0.0.0"),
                    "window_start": first_time, "window_end": last_time,
                    "detail": "Múltiplas falhas de login seguidas de sucesso."
                })
    return alerts

def detect_privilege_escalation(events):
    alerts = []
    sorted_events = sorted(events, key=lambda x: x["EventTime"])
    create_users = [e for e in sorted_events if e["EventName"] == "CreateUser"]

    for ce in create_users:
        created_user = ce["CloudTrailEvent"].get("requestParameters", {}).get("userName")
        
        # ------------------------------------------------------------------
        # APLICAÇÃO DO TUNING: Filtra o falso positivo se o usuário for conhecido
        # ------------------------------------------------------------------
        if created_user in SAFE_BASELINE["privilege_escalation"]["usuarios_autorizados"]:
            continue # Ignora o disparo do alerta pois faz parte da linha de base segura
            
        c_time = ce["EventTime"]
        
        follow_ups = [
            e for e in sorted_events 
            if e["EventName"] in ("CreateAccessKey", "AttachUserPolicy")
            and e["CloudTrailEvent"].get("requestParameters", {}).get("userName") == created_user
            and c_time < e["EventTime"] < c_time + timedelta(minutes=5)
        ]
        if follow_ups:
            alerts.append({
                "rule": "privilege_escalation", "severity": "Alta", "username": created_user,
                "source_ip": ce["CloudTrailEvent"].get("sourceIPAddress", "0.0.0.0"), 
                "window_start": c_time, "window_end": follow_ups[-1]["EventTime"],
                "detail": "Usuário criado recebeu privilégios ou chaves administrativas em curto intervalo."
            })
    return alerts

def detect_off_hours_activity(events):
    alerts = []
    for e in events:
        if e["EventName"] == "DeleteSecurityGroup" and (0 <= e["EventTime"].hour < 6):
            alerts.append({
                "rule": "off_hours_activity", "severity": "Média", "username": e["Username"],
                "source_ip": e["CloudTrailEvent"].get("sourceIPAddress", "0.0.0.0"), 
                "window_start": e["EventTime"], "window_end": e["EventTime"],
                "detail": f"Modificação de infraestrutura crítica realizada de madrugada ({e['EventTime'].strftime('%H:%M')})."
            })
    return alerts

def detect_log_tampering(events):
    alerts = []
    for e in events:
        if e["EventName"] == "StopLogging":
            alerts.append({
                "rule": "log_tampering", "severity": "Crítica", "username": e["Username"],
                "source_ip": e["CloudTrailEvent"].get("sourceIPAddress", "0.0.0.0"), 
                "window_start": e["EventTime"], "window_end": e["EventTime"],
                "detail": "Tentativa de desativação dos logs de auditoria do AWS CloudTrail."
            })
    return alerts

def run_all_audits(events):
    alerts = []
    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_privilege_escalation(events))
    alerts.extend(detect_off_hours_activity(events))
    alerts.extend(detect_log_tampering(events))
    return alerts

def print_alerts_table(alerts):
    table = Table(title="CloudTrail Sentinel — Alertas Detectados")
    table.add_column("Severidade", justify="center")
    table.add_column("Regra")
    table.add_column("Usuário")
    table.add_column("Detalhe")
    
    for a in alerts:
        color = "bold red" if a["severity"] in ("Alta", "Crítica") else "yellow"
        table.add_row(f"[{color}]{a['severity']}[/{color}]", a["rule"], a["username"], a["detail"])
    console.print(table)