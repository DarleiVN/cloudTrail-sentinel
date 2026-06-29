import random
import uuid
from datetime import datetime, timedelta

SUSPICIOUS_IP_POOL = ["203.0.113.45", "198.51.100.23", "192.0.2.77"]

def _base_event(event_name, username, source_ip, event_time, extra_fields=None):
    """Monta um evento idêntico ao formato JSON do AWS CloudTrail."""
    event = {
        "EventId": str(uuid.uuid4()),
        "EventName": event_name,
        "EventTime": event_time,
        "Username": username,
        "CloudTrailEvent": {
            "eventVersion": "1.08",
            "userIdentity": {"type": "IAMUser", "userName": username},
            "eventTime": event_time.isoformat() + "Z",
            "eventSource": "signin.amazonaws.com",
            "eventName": event_name,
            "sourceIPAddress": source_ip,
            "responseElements": None,
        },
        "IsSynthetic": True
    }
    if extra_fields:
        event["CloudTrailEvent"].update(extra_fields)
    return event

def simulate_brute_force(start_time, username="auditor-test", attempts=5):
    """Cenário 1: Múltiplas falhas de autenticação na console seguidas de sucesso."""
    events = []
    attacker_ip = random.choice(SUSPICIOUS_IP_POOL)
    current_time = start_time

    for _ in range(attempts - 1):
        events.append(_base_event(
            event_name="ConsoleLogin", username=username, source_ip=attacker_ip,
            event_time=current_time, extra_fields={"responseElements": {"ConsoleLogin": "Failure"}}
        ))
        current_time += timedelta(seconds=random.randint(2, 5))

    events.append(_base_event(
        event_name="ConsoleLogin", username=username, source_ip=attacker_ip,
        event_time=current_time, extra_fields={"responseElements": {"ConsoleLogin": "Success"}}
    ))
    return events

def simulate_privilege_escalation(start_time, username="auditor-test"):
    """Cenário 2: Criação rápida de usuário seguida de anexação de privilégios e chaves."""
    new_user = f"temp-user-{random.randint(1000, 9999)}"
    t0 = start_time
    return [
        _base_event("CreateUser", username, "10.0.0.5", t0, {"requestParameters": {"userName": new_user}}),
        _base_event("CreateAccessKey", username, "10.0.0.5", t0 + timedelta(seconds=10), {"requestParameters": {"userName": new_user}}),
        _base_event("AttachUserPolicy", username, "10.0.0.5", t0 + timedelta(seconds=20), {
            "requestParameters": {"userName": new_user, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        })
    ]

def simulate_off_hours_activity(start_time, username="auditor-test"):
    """Cenário 3: Modificação destrutiva de infraestrutura crítica na madrugada."""
    off_hour_time = start_time.replace(hour=3, minute=15)
    return [_base_event("DeleteSecurityGroup", username, "10.0.0.5", off_hour_time)]

def simulate_log_tampering(start_time, username="auditor-test"):
    """Cenário 4: Tentativa de desativação da trilha de auditoria do CloudTrail."""
    return [_base_event("StopLogging", username, "10.0.0.5", start_time)]

def simulate_s3_exfiltration(start_time, username="attacker-session"):
    """Cenário 5: Exfiltração de dados (Remoção de travas públicas + Abertura de Bucket)."""
    bucket_name = "dados-clientes-confidencial"
    attacker_ip = random.choice(SUSPICIOUS_IP_POOL)
    t0 = start_time
    
    return [
        _base_event(
            event_name="DeletePublicAccessBlock", username=username, source_ip=attacker_ip, event_time=t0,
            extra_fields={
                "eventSource": "s3.amazonaws.com",
                "requestParameters": {"bucketName": bucket_name}
            }
        ),
        _base_event(
            event_name="PutBucketPolicy", username=username, source_ip=attacker_ip, event_time=t0 + timedelta(minutes=2),
            extra_fields={
                "eventSource": "s3.amazonaws.com",
                "requestParameters": {
                    "bucketName": bucket_name,
                    "Policy": '{"Principal":"*","Effect":"Allow"}'
                }
            }
        )
    ]

def simulate_guardduty_tampering(start_time, username="compromised-admin"):
    """Cenário 6: Evasão de Defesa (Destruição do Detector do AWS GuardDuty)."""
    attacker_ip = random.choice(SUSPICIOUS_IP_POOL)
    return [
        _base_event(
            event_name="DeleteDetector", username=username, source_ip=attacker_ip, event_time=start_time,
            extra_fields={
                "eventSource": "guardduty.amazonaws.com",
                "requestParameters": {"detectorId": "gd-detector-12345"}
            }
        )
    ]

def generate_synthetic_timeline(base_time=None):
    """Orquestra e centraliza a linha do tempo sintética contendo todos os 6 vetores de ataque."""
    base_time = base_time or datetime.now()
    synthetic_events = []
    
    # 1. Força Bruta (5 eventos)
    synthetic_events.extend(simulate_brute_force(base_time + timedelta(minutes=5)))
    
    # 2. Escalonamento de Privilégio (3 eventos)
    synthetic_events.extend(simulate_privilege_escalation(base_time + timedelta(minutes=30)))
    
    # 3. Atividade fora de hora (1 evento)
    synthetic_events.extend(simulate_off_hours_activity(base_time))
    
    # 4. Violação de Log (1 evento)
    synthetic_events.extend(simulate_log_tampering(base_time + timedelta(hours=2)))
    
    # 5. Exfiltração S3 (2 eventos)
    synthetic_events.extend(simulate_s3_exfiltration(base_time + timedelta(hours=1)))
    
    # 6. Invasão GuardDuty (1 evento)
    synthetic_events.extend(simulate_guardduty_tampering(base_time + timedelta(hours=1, minutes=30)))
    
    return synthetic_events