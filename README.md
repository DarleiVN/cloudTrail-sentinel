<div align="center">

# 🛡️ CloudTrail Sentinel

**Pipeline híbrido de detecção de ameaças para logs do AWS CloudTrail**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![AWS](https://img.shields.io/badge/AWS-Boto3-FF9900?style=flat-square&logo=amazonaws&logoColor=white)](https://boto3.amazonaws.com)
[![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org)
[![Grafana](https://img.shields.io/badge/Observability-Grafana-F46800?style=flat-square&logo=grafana&logoColor=white)](https://grafana.com)

</div>

---

## Sobre o projeto

O **CloudTrail Sentinel** ingere eventos reais da API `LookupEvents` da AWS via Boto3 e os combina com um simulador interno de vetores de ataque  100% sintético e controlado para homologar regras de detecção de ameaças sem necessidade de infraestrutura paga.

O foco é na camada analítica: correlação sequencial de eventos com janelas temporais deslizantes, mapeadas diretamente ao framework **MITRE ATT&CK**.

![CloudTrail Sentinel Engine](sentinel_pipeline.gif)

---

## Arquitetura

```
┌─────────────────────────────────────────────────────────┐
│                   CLOUDTRAIL SENTINEL                   │
│                                                         │
│  ┌─────────────────┐      ┌──────────────────────────┐  │
│  │  AWS API        │      │  Motor Analítico         │  │
│  │  LookupEvents   │─────▶│  auditors.py             │  │
│  └─────────────────┘      │  (correlação + MITRE)    │  │
│                            └──────────┬───────────────┘  │
│  ┌─────────────────┐                  │                  │
│  │  Simulador      │─────────────────▶│                  │
│  │  de Ataques     │                  ▼                  │
│  └─────────────────┘      ┌──────────────────────────┐  │
│                            │  SQLite /opt/sentinel/   │  │
│                            │  + Grafana Dashboard     │  │
│                            └──────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

| Decisão | Justificativa |
|---|---|
| `LookupEvents` direto via SDK | Custo zero, sem S3 ou trail pago |
| SQLite em `/opt/sentinel/` | Contorna `ProtectHome=true` do systemd |
| Simulador interno | Testa regras sem expor dados reais |
| Expurgo automático (7 dias) | Conformidade com políticas de retenção |

---

## Regras de Detecção

O motor analítico correlaciona eventos em janelas temporais para identificar 6 táticas. Identidades de automação autorizadas são suprimidas via `SAFE_BASELINE` para reduzir alert fatigue.

| Severidade | Tática | MITRE | Lógica |
|---|---|---|---|
| 🔴 Crítica | `log_tampering` | T1562.008 | Qualquer chamada `StopLogging` |
| 🔴 Crítica | `s3_data_exfiltration` | T1530 | `RemovePublicAccessBlock` → `PutBucketPolicy` no mesmo bucket |
| 🔴 Crítica | `defense_evasion_guardduty` | T1562.001 | `DeleteDetector` em detector ativo |
| 🟠 Alta | `brute_force` | T1110 | N falhas de `ConsoleLogin` → sucesso em < 5 min |
| 🟠 Alta | `privilege_escalation` | T1078.004 | `CreateUser` → `AttachUserPolicy` Admin ou `CreateAccessKey` |
| 🟡 Média | `off_hours_activity` | T1078 | Ações destrutivas entre 00h–06h UTC |

---

## Stack

```
Python 3.10+   Core do pipeline e simulador
Boto3          Ingestão via AWS LookupEvents API
SQLite         Persistência leve, sem servidor
Grafana        Dashboard de triagem por severidade
Rich           Saídas de terminal formatadas
```

---

## Setup

### 1. Clone e prepare o diretório isolado

```bash
git clone https://github.com/DarleiVN/cloudtrail-sentinel.git
cd cloudtrail-sentinel
sudo mkdir -p /opt/sentinel && sudo chown -R $USER: /opt/sentinel
```

### 2. Ambiente virtual

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Credenciais AWS

Crie um arquivo `.env` na raiz:

```env
AWS_ACCESS_KEY_ID=sua_chave_aqui
AWS_SECRET_ACCESS_KEY=seu_secret_aqui
AWS_DEFAULT_REGION=us-east-1
```

> Sem credenciais, o pipeline ativa o modo fallback e roda 100% no simulador local.

### 4. Execute

```bash
PYTHONPATH=src python3 src/main.py
```

---

## Grafana

O banco em `/opt/sentinel/sentinel.db` alimenta o Grafana via plugin SQLite nativo com três painéis: timeline de incidentes críticos, risk score por identidade/role e tabela de triagem filtrável por severidade.

---

## Estrutura

```
cloudtrail-sentinel/
├── src/
│   ├── main.py          # Entrypoint
│   ├── ingestor.py      # AWS API + simulador
│   ├── auditors.py      # Motor de correlação
│   └── storage.py       # SQLite + expurgo
├── requirements.txt
└── .env.example
```

---

<div align="center">

*Portfólio — Blue Team / DevSecOps / Cloud Security Engineering*

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/darlei-vieira-5394732b6/)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/DarleiVN/cloudTrail-sentinel)

</div>