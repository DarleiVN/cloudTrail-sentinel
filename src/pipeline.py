import os
import json
import boto3
from datetime import datetime, timedelta, timezone
from rich.console import Console

console = Console()

class CloudTrailCollector:
    def __init__(self):
        """Inicializa o cliente Boto3 consumindo chaves injetadas no ambiente (Seção 8.4)."""
        self.client = boto3.client(
            'cloudtrail',
            aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
            region_name=os.getenv("AWS_DEFAULT_REGION", "us-east-1")
        )

    def coletar_eventos_reais(self, horas_atras=24):
        """Executa a chamada LookupEvents e descompacta a subestrutura JSON string (Seção 5.3)."""
        console.print(f"[yellow][*][/yellow] Consultando histórico real da API AWS CloudTrail...")
        
        # O SDK Boto3 exige datetimes conscientes com fuso horário (Aware) para filtragem
        limite_tempo = datetime.now(timezone.utc) - timedelta(hours=horas_atras)
        eventos_reais = []

        try:
            paginator = self.client.get_paginator('lookup_events')
            paginas = paginator.paginate(StartTime=limite_tempo)

            for pagina in paginas:
                for evento in pagina.get('Events', []):
                    # Descompactação crítica do nó string retornado pela AWS
                    raw_cloudtrail_str = evento.get("CloudTrailEvent", "{}")
                    try:
                        log_parsed = json.loads(raw_cloudtrail_str)
                    except (json.JSONDecodeError, TypeError):
                        log_parsed = {}

                    # Normalização idêntica para não quebrar o motor linear (Seção 4)
                    eventos_reais.append({
                        "EventId": evento.get("EventId"),
                        "EventName": evento.get("EventName"),
                        "EventTime": evento.get("EventTime"),  # Datetime nativo do Boto3
                        "Username": evento.get("Username"),
                        "CloudTrailEvent": log_parsed,
                        "IsSynthetic": False  # Metadado interno de auditoria (Seção 5.3)
                    })
            
            console.print(f"[green][✓][/green] {len(eventos_reais)} eventos reais importados da AWS.")
            return eventos_reais

        except Exception as e:
            console.print(f"[red][X] Erro de conexão com a API AWS:[/red] {e}")
            console.print("[yellow][!] Solução de contorno Híbrida ativa:[/yellow] Operando exclusivamente com a massa simulada.")
            return []

    def mesclar_dados_hibridos(self, reais, sinteticos):
        """Mescla e ordena cronologicamente a linha do tempo (Seção 4)."""
        linha_tempo = reais + sinteticos
        
        # Normalização de datetimes conscientes vs ingênuos para evitar colisão de tipos no Python
        for e in linha_tempo:
            if hasattr(e["EventTime"], "tzinfo") and e["EventTime"].tzinfo is not None:
                e["EventTime"] = e["EventTime"].replace(tzinfo=None)
                
        # Ordenação cronológica estrita para garantir a eficácia da janela deslizante do motor
        linha_tempo.sort(key=lambda x: x["EventTime"])
        return linha_tempo