from collections import deque, defaultdict
from datetime import timedelta
from rich.console import Console
from rich.table import Table

console = Console()
BRUTE_FORCE_WINDOW_SIZE = 5
BRUTE_FORCE_TIME_LIMIT = timedelta(minutes=5)

# ------------------------------------------------------------------
# SEÇÃO DE TUNING: Linha de Base de Comportamentos Autorizados (Seção 10)
# ------------------------------------------------------------------
SAFE_BASELINE = {
    "privilege_escalation": {
        "usuarios_autorizados": ["cloudtrail-sentinel-reader"],
        "motivo": "Setup de infraestrutura programática isolada do portfólio técnico."
    }
}

def detect_brute_force(events):
    """Regra 1: Múltiplos eventos ConsoleLogin com falha seguidos por sucesso."""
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
                    "detail": "Múltiplas falhas de login seguidas de sucesso."
                })
    return alerts

def detect_privilege_escalation(events):
    """Regra 2: Criação de usuário seguida de anexação imediata de privilégios adm."""
    alerts = []
    sorted_events = sorted(events, key=lambda x: x["EventTime"])
    create_users = [e for e in sorted_events if e["EventName"] == "CreateUser"]

    for ce in create_users:
        created_user = ce["CloudTrailEvent"].get("requestParameters", {}).get("userName")
        
        # Filtro de Tuning ativo
        if created_user in SAFE_BASELINE["privilege_escalation"]["usuarios_autorizados"]:
            continue
            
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
                "detail": "Usuário criado recebeu privilégios ou chaves administrativas em curto intervalo."
            })
    return alerts

def detect_off_hours_activity(events):
    """Regra 3: Modificações críticas de infraestrutura na madrugada."""
    alerts = []
    for e in events:
        if e["EventName"] == "DeleteSecurityGroup" and (0 <= e["EventTime"].hour < 6):
            alerts.append({
                "rule": "off_hours_activity", "severity": "Média", "username": e["Username"],
                "detail": f"Modificação de infraestrutura crítica realizada de madrugada ({e['EventTime'].strftime('%H:%M')})."
            })
    return alerts

def detect_log_tampering(events):
    """Regra 4: Tentativas de interrupção da trilha do CloudTrail (Seção 9.3)."""
    alerts = []
    for e in events:
        if e["EventName"] == "StopLogging":
            alerts.append({
                "rule": "log_tampering", "severity": "Crítica", "username": e["Username"],
                "detail": "Tentativa de desativação dos logs de auditoria do AWS CloudTrail."
            })
    return alerts

def detect_s3_exfiltration(events):
    """Regra 5: Remoção de blocos públicos seguidos de alteração de política no mesmo bucket."""
    alerts = []
    sorted_events = sorted(events, key=lambda x: x["EventTime"])
    put_policies = [e for e in sorted_events if e["EventName"] == "PutBucketPolicy"]
    
    for p_ev in put_policies:
        bucket = p_ev["CloudTrailEvent"].get("requestParameters", {}).get("bucketName")
        u_time = p_ev["EventTime"]
        usuario = p_ev["Username"]
        
        pre_attack = [
            e for e in sorted_events
            if e["EventName"] == "DeletePublicAccessBlock"
            and e["Username"] == usuario
            and e["CloudTrailEvent"].get("requestParameters", {}).get("bucketName") == bucket
            and u_time - timedelta(minutes=10) <= e["EventTime"] <= u_time
        ]
        
        if pre_attack:
            alerts.append({
                "rule": "s3_data_exfiltration", "severity": "Crítica", "username": usuario,
                "detail": f"Vazamento de dados: Remoção de restrições seguida de abertura pública do Bucket S3 ({bucket})."
            })
    return alerts

def detect_guardduty_tampering(events):
    """Regra 6: Tentativa de destruição do detector ativo do GuardDuty."""
    alerts = []
    for e in events:
        if e["EventName"] == "DeleteDetector":
            alerts.append({
                "rule": "defense_evasion_guardduty", "severity": "Crítica", "username": e["Username"],
                "detail": "Evasão de Defesa: Tentativa de destruição do detector ativo do AWS GuardDuty."
            })
    return alerts

def run_all_audits(events):
    """Centraliza a execução sequencial do motor de correlação."""
    alerts = []
    alerts.extend(detect_brute_force(events))
    alerts.extend(detect_privilege_escalation(events))
    alerts.extend(detect_off_hours_activity(events))
    alerts.extend(detect_log_tampering(events))
    alerts.extend(detect_s3_exfiltration(events))
    alerts.extend(detect_guardduty_tampering(events))
    return alerts

def print_alerts_table(alerts):
    """Renderiza a saída rica em formatação de tabela no terminal (Seção 8.1)."""
    table = Table(title="CloudTrail Sentinel — Alertas Detectados")
    table.add_column("Severidade", justify="center")
    table.add_column("Regra")
    table.add_column("Usuário")
    table.add_column("Detalhe")
    
    for a in alerts:
        color = "bold red" if a["severity"] in ("Alta", "Crítica") else "yellow"
        table.add_row(f"[{color}]{a['severity']}[/{color}]", a["rule"], a["username"], a["detail"])
    console.print(table)