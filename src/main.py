import os
from datetime import datetime, timezone
from rich.console import Console

# Importações dos teus módulos locais
from pipeline import CloudTrailCollector
from database import SentinelDB
from attack_simulator import generate_synthetic_timeline
from auditors import run_all_audits, print_alerts_table

console = Console()

def normalizar_para_o_motor(eventos):
    """
    Garante que tanto eventos reais quanto sintéticos possuam a mesma estrutura
    interna esperada pelo auditors.py e remove conflitos de fuso horário.
    """
    eventos_normalizados = []
    
    for e in eventos:
        # 1. Garante que o EventTime seja datetime "ingênuo" (sem tz) para evitar quebras de comparação
        dt = e["EventTime"]
        if isinstance(dt, str):
            # Se veio string (do banco ou pipeline), converte
            dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.replace(tzinfo=None)
            
        # 2. Reconstrói o evento garantindo a existência do bloco 'CloudTrailEvent'
        # exigido pelas regras atuais do auditors.py
        if "CloudTrailEvent" not in e:
            # Evento real vindo do pipeline simplificado
            mock_cloudtrail_event = {
                "sourceIPAddress": e.get("SourceIPAddress", "0.0.0.0"),
                "requestParameters": {"userName": e.get("Username")},
                "responseElements": {"ConsoleLogin": "Success"} # Padrão para eventos reais legítimos
            }
            e["CloudTrailEvent"] = mock_cloudtrail_event
            
        # Atualiza o campo com o datetime tratado
        e["EventTime"] = dt
        eventos_normalizados.append(e)
        
    return eventos_normalizados

def executar_pipeline_sentinel():
    console.print("[bold blue]=== CLOUDTRAIL SENTINEL - EXECUÇÃO DO PIPELINE ===[/bold blue]\n")
    
    # Inicializa o Banco e o Coletor
    db = SentinelDB()
    coletor = CloudTrailCollector()
    
    # 1. Coleta os dados reais da AWS (últimas 24 horas para dar volume de contexto legítimo)
    # Se não houver chaves válidas no .env, retornará uma lista vazia de forma segura
    eventos_reais = coletor.coletar_eventos_reais(horas_atras=24)
    
    # 2. Gera os cenários de ataque sintéticos do simulador
    # Forçamos o uso de datetime ingênuo para alinhar com o padrão padrão do script
    base_time_simulacao = datetime.now()
    eventos_sinteticos = generate_synthetic_timeline(base_time=base_time_simulacao)
    
    # Converte a marca do simulador para o padrão do banco
    for es in eventos_sinteticos:
        es["IsSynthetic"] = True
        
    # 3. Mescla as fontes criando os dados híbridos
    linha_tempo_bruta = coletor.mesclar_dados_hibridos(eventos_reais, eventos_sinteticos)
    
    # 4. Normaliza estruturas e fusos horários
    linha_tempo_preparada = normalizar_para_o_motor(linha_tempo_bruta)
    
    # 5. Salva a linha do tempo bruta no Banco de Dados para consumo do Grafana
    # Passamos uma cópia adaptada para string para o SQLite não reclamar de objetos nativos
    db.salvar_eventos(linha_tempo_preparada)
    
    # 6. Executa o Motor de Auditoria sobre a massa de dados limpa
    console.print("\n[yellow][*][/yellow] Processando regras de correlação de segurança...")
    alertas_detectados = run_all_audits(linha_tempo_preparada)
    
    # 7. Exibe os resultados no terminal
    print_alerts_table(alertas_detectados)
    
    # 8. Salva os alertas gerados no Banco de Dados
    for alerta in alertas_detectados:
        db.salvar_alerta(
            id_evento=None,
            regra=alerta["rule"],
            severidade=alerta["severity"],
            detalhes=alerta["detail"]
        )
        
    # [NOVO] 9. Governança: Aplica a retenção antes de fechar o banco
    db.aplicar_politica_retencao(dias_manutencao=7)
        
    db.fechar()
    console.print("\n[green][✓][/green] Pipeline finalizado com sucesso!")

if __name__ == "__main__":
    executar_pipeline_sentinel()