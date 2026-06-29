# --------------------------------------------------------
# Roteiro VHS Dinâmico (Ritmo Ajustado — 25% Mais Rápido)
# --------------------------------------------------------

# Nome do ficheiro final de saída
Output sentinel_pipeline.gif

# Definições estéticas mantidas para evitar cortes
Set Shell "bash"
Set FontSize 20
Set FontFamily "JetBrains Mono"
Set Width 1420
Set Height 1400
Set Padding 40
Set Theme "Catppuccin Mocha"

# Limpeza inicial veloz
Hide
Type "clear" Enter
Sleep 1s
Show

# --- 1. COMANDO DE LIMPEZA DE CACHE ---
Type "rm -rf src/__pycache__"
Sleep 1s
Enter
Sleep 1.5s

# --- 2. EXECUÇÃO DO PIPELINE DE SECOPS ---
Type "PYTHONPATH=src python3 src/main.py"
Sleep 1.5s
Enter

# --- 3. TEMPO DE RESPOSTA RECALIBRADO ---
# Coletor Boto3 varrendo a AWS e alimentando o SQLite
Sleep 3.5s

# Motor analítico processando as 6 regras de correlação
Sleep 3s

# Pausa final otimizada para validação dos resultados e encerramento do ciclo
Sleep 13.5s
