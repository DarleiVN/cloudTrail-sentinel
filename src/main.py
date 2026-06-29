import os
from datetime import datetime
from dotenv import load_dotenv
from rich.console import Console


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(dotenv_path=os.path.join(BASE_DIR, ".env"))

from pipeline import CloudTrailCollector
from database import SentinelDB
from attack_simulator import generate_synthetic_timeline
from auditors import run_all_audits, print_alerts_table

console = Console()

def executar_pipeline_sentinel():
    console.print("[bold blue]=== CLOUDTRAIL SENTINEL — ENGINE OPERACIONAL ===[/bold blue]\n")
    
    db = SentinelDB()
    coletor = CloudTrailCollector()
    
    # 1. Ingestão de dados (Seção 5.3)
    eventos_reais = coletor.coletar_eventos_reais(horas_atras=24)
    eventos_sinteticos = generate_synthetic_timeline(base_time=datetime.now())
    
    # 2. Fusão e normalização da linha do tempo híbrida/sintética
    linha_tempo_hibrida = coletor.mesclar_dados_hibridos(eventos_reais, eventos_sinteticos)
    
    # 3. Persistência da linha do tempo combinada no SQLite (Seção 8.3)
    db.salvar_eventos(linha_tempo_hibrida)
    
    # 4. Análise e correlação de segurança expandida para 6 regras (Seção 6)
    console.print("\n[yellow][*][/yellow] Processando regras analíticas de correlação...")
    alertas_detectados = run_all_audits(linha_tempo_hibrida)
    
    # 5. Output visual formatado no terminal via Rich
    print_alerts_table(alertas_detectados)
    
    # 6. Gravação dos alarmes gerados em lote (Otimizado)
    db.salvar_alertas_calculados(alertas_detectados)
    
    # 7. Governança e Política de Retenção de Dados (Seção 9.4)
    db.aplicar_politica_retencao(dias_manutencao=7)
    
    db.fechar()
    console.print("\n[green][✓][/green] Ciclo operacional do pipeline finalizado com sucesso.")

if __name__ == "__main__":
    executar_pipeline_sentinel()