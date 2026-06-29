import os
import json
import boto3
from datetime import datetime, timedelta, timezone
from rich.console import Console

console = Console()

class CloudTrailCollector:
    def __init__(self):
        """Inicializa o SDK Boto3 com as credenciais injetadas via dotenv (Seção 8.2)."""
        self.client = boto3.client(
            'cloudtrail',
            aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
            region_name=os.getenv("AWS_DEFAULT_REGION", "us-east-1")
        )

    def coletar_eventos_reais(self, horas_atras=24):
        """Consome a API LookupEvents e extrai os nós internos de JSON (Seção 5.3)."""
        console.print(f"[yellow][*][/yellow] Iniciando varredura via SDK Boto3 na conta AWS...")
        
    
        limite_tempo = datetime.now(timezone.utc) - timedelta(hours=horas_atras)
        eventos_reais = []

        try:
            paginator = self.client.get_paginator('lookup_events')
            paginas = paginator.paginate(StartTime=limite_tempo)

            for pagina in paginas:
                for evento in pagina.get('Events', []):
                    # Descompactação obrigatória da string JSON da AWS
                    raw_str = evento.get("CloudTrailEvent", "{}")
                    try:
                        log_descompactado = json.loads(raw_str)
                    except (json.JSONDecodeError, TypeError):
                        log_descompactado = {}

                    eventos_reais.append({
                        "EventId": evento.get("EventId"),
                        "EventName": evento.get("EventName"),
                        "EventTime": evento.get("EventTime"), # Objeto datetime nativo da AWS
                        "Username": evento.get("Username"),
                        "CloudTrailEvent": log_descompactado,
                        "IsSynthetic": False # Metadado explícito para auditoria (Seção 5.3)
                    })
            
            console.print(f"[green][✓][/green] {len(eventos_reais)} eventos REAIS importados da AWS.")
            return eventos_reais

        except Exception as e:
            console.print(f"[red][X] Falha na API real da AWS ou chaves ausentes.[/red]")
            console.print("[yellow][!] Fallback ativo:[/yellow] Prosseguindo em modo de Laboratório Sintético Puro.")
            return []

    def mesclar_dados_hibridos(self, reais, sinteticos):
        """Unifica as fontes e remove os fusos horários para compatibilidade com o motor."""
        linha_tempo = reais + sinteticos
        
       
        for e in linha_tempo:
            if hasattr(e["EventTime"], "tzinfo") and e["EventTime"].tzinfo is not None:
                e["EventTime"] = e["EventTime"].replace(tzinfo=None)
                
        # Ordenação cronológica estrita para garantir a janela deslizante
        linha_tempo.sort(key=lambda x: x["EventTime"])
        return linha_tempo