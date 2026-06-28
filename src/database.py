import sqlite3
from datetime import datetime, timedelta
from rich.console import Console

console = Console()
DB_PATH = "sentinel.db" # Banco de dados SQLite conforme Seção 8.3 [cite: 62]

class SentinelDB:
    def __init__(self):
        self.conn = sqlite3.connect(DB_PATH)
        self.cursor = self.conn.cursor()
        self._criar_estrutura()

    def _criar_estrutura(self):
        """Cria o esquema respeitando a separação de dados híbridos e metadados."""
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS eventos (
                id_evento TEXT PRIMARY KEY,
                nome_evento TEXT NOT NULL,
                data_evento TEXT NOT NULL,
                usuario TEXT,
                ip_origem TEXT,
                eh_sintetico INTEGER NOT NULL
            )
        """)
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS alertas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                id_evento TEXT,
                regra_detecao TEXT NOT NULL,
                severidade TEXT NOT NULL,
                data_alerta TEXT NOT NULL,
                detalhes TEXT,
                FOREIGN KEY (id_evento) REFERENCES eventos (id_evento)
            )
        """)
        self.conn.commit()

    def salvar_eventos(self, linha_tempo):
        """Persiste a linha do tempo híbrida utilizando blocos otimizados (executemany)."""
        query = """
            INSERT OR IGNORE INTO eventos (id_evento, nome_evento, data_evento, usuario, ip_origem, eh_sintetico)
            VALUES (?, ?, ?, ?, ?, ?)
        """
        dados = []
        for e in linha_tempo:
            dt_str = e["EventTime"].isoformat() if hasattr(e["EventTime"], "isoformat") else str(e["EventTime"])
            ip = e.get("CloudTrailEvent", {}).get("sourceIPAddress", "0.0.0.0")
            
            dados.append((
                e["EventId"],
                e["EventName"],
                dt_str,
                e["Username"],
                ip,
                int(e["IsSynthetic"])
            ))
            
        self.cursor.executemany(query, dados)
        self.conn.commit()
        console.print(f"[green][✓][/green] {len(dados)} eventos processados/sincronizados no SQLite.")

    def salvar_alerta(self, id_evento, regra, severidade, detalhes=""):
        """Salva um único alerta de segurança detectado."""
        query = """
            INSERT INTO alertas (id_evento, regra_detecao, severidade, data_alerta, detalhes)
            VALUES (?, ?, ?, ?, ?)
        """
        self.cursor.execute(query, (id_evento, regra, severidade, datetime.utcnow().isoformat(), detalhes))
        self.conn.commit()
        console.print(f"[bold red][![ALERTA] {regra} ({severidade}) registrado no banco![/bold red]")

    # CORREÇÃO DA ASSINATURA: Nome alterado para bater com o argumento do main.py
    def aplicar_politica_retencao(self, dias_manutencao=7):
        """Cumpre a Seção 9.4: Expira logs antigos para garantir conformidade de armazenamento."""
        limite = (datetime.utcnow() - timedelta(days=dias_manutencao)).isoformat()
        
        self.cursor.execute("DELETE FROM eventos WHERE data_evento < ?", (limite,))
        self.cursor.execute("DELETE FROM alertas WHERE data_alerta < ?", (limite,))
        
        self.conn.commit()
        console.print(f"[yellow][*][/yellow] Política de retenção aplicada. Dados anteriores a {limite} expurgados[cite: 81].")

    def fechar(self):
        self.conn.close()