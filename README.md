<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-blue?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/License-Educacional-yellow?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/OWASP-Inspired-red?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Módulos-3_Ativos-success?style=for-the-badge"/>
</p>

```
██╗    ██╗███████╗██████╗  █████╗ ██████╗ ███╗   ███╗ ██████╗ ██████╗
██║    ██║██╔════╝██╔══██╗██╔══██╗██╔══██╗████╗ ████║██╔═══██╗██╔══██╗
██║ █╗ ██║█████╗  ██████╔╝███████║██████╔╝██╔████╔██║██║   ██║██████╔╝
██║███╗██║██╔══╝  ██╔══██╗██╔══██║██╔══██╗██║╚██╔╝██║██║   ██║██╔══██╗
╚███╔███╔╝███████╗██████╔╝██║  ██║██║  ██║██║ ╚═╝ ██║╚██████╔╝██║  ██║
 ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝
```

# 🛡️ WebArmor — Automated Web Security Audit Tool

**Ferramenta de auditoria de segurança web automatizada com 3 módulos independentes.**
Detecta má configuração de cabeçalhos HTTP, vazamento de informações e XSS Refletido.

> ⚠️ **Uso exclusivo para auditorias autorizadas e fins educacionais.**
> Veja o [Aviso Legal](#️-aviso-legal) antes de utilizar.

---

## 📋 Índice

- [Sobre o Projeto](#-sobre-o-projeto)
- [Módulos de Auditoria](#-módulos-de-auditoria)
- [Técnicas Aplicadas](#️-técnicas-aplicadas)
- [Instalação](#-instalação)
- [Como Usar](#-como-usar)
- [Exemplo de Output](#-exemplo-de-output)
- [Roadmap](#️-roadmap)
- [Aviso Legal](#️-aviso-legal)

---

## 🔍 Sobre o Projeto

O **WebArmor** é uma ferramenta CLI de auditoria de segurança web inspirada em padrões do **OWASP** e em ferramentas profissionais como **Nikto** e **OWASP ZAP**. Desenvolvida inteiramente em Python, ela automatiza três etapas fundamentais de um pentest web básico:

1. Verificação de configurações de segurança nos cabeçalhos HTTP
2. Detecção de vazamento de informações sensíveis e caminhos expostos
3. Prova de conceito de XSS Refletido com verificação de escape

O projeto demonstra domínio de **programação de redes**, **análise de HTML**, **segurança de aplicações web** e **arquitetura de software modular**.

---

## 🧩 Módulos de Auditoria

### Módulo 1 — Auditoria de Cabeçalhos HTTP (Security Hardening)

Verifica a presença e configuração dos cabeçalhos de segurança recomendados pelo OWASP:

| Cabeçalho | Proteção | Severidade se ausente |
|---|---|---|
| `Content-Security-Policy` | Mitigação de XSS e injeções | 🔴 ALTO |
| `Strict-Transport-Security` | Força uso de HTTPS (HSTS) | 🔴 ALTO |
| `X-Frame-Options` | Prevenção de Clickjacking | 🟡 MÉDIO |
| `X-Content-Type-Options` | Prevenção de MIME-sniffing | 🟡 MÉDIO |
| `Referrer-Policy` | Controle de vazamento de URLs | 🟡 MÉDIO |

---

### Módulo 2 — Vazamento de Informações (Information Disclosure)

**2a. Análise de cabeçalhos sensíveis:**
- Detecta exposição de versão nos cabeçalhos `Server` e `X-Powered-By`
- Usa regex para identificar padrões `x.y` que revelam versões específicas do servidor

**2b. Content Directory Discovery:**
- Testa ~20 caminhos sensíveis comuns: `/.git/config`, `/.env`, `/wp-admin/`, `/phpmyadmin/`, `/swagger.json`, entre outros
- Classifica por código HTTP: `200` (acessível) → 🟡 MÉDIO | `403` (existe mas bloqueado) → 🟢 BAIXO

---

### Módulo 3 — Reflected XSS (Prova de Conceito)

Teste completo em três frentes com verificação de escape para eliminar falsos positivos:

```python
# Verifica se o payload foi refletido SEM escape — evita falso positivo
escaped_variants = [
    XSS_PAYLOAD.replace("<", "&lt;").replace(">", "&gt;"),
    XSS_PAYLOAD.replace("<", "&#60;").replace(">", "&#62;"),
    XSS_PAYLOAD.replace("<", "&#x3C;").replace(">", "&#x3E;"),
]
is_escaped = any(variant in body for variant in escaped_variants)
```

- **Parâmetros existentes** — detecta e testa parâmetros já presentes na query string da URL
- **Parâmetros comuns** — testa 16 parâmetros conhecidos (`q`, `search`, `id`, `redirect`, `callback`...)
- **Formulários HTML** — usa `BeautifulSoup` para descobrir e testar campos de formulários GET e POST

---

## 🛠️ Técnicas Aplicadas

| Técnica | Implementação |
|---|---|
| **Sessão HTTP profissional** | `requests.Session` com `User-Agent` customizado, `Accept-Language` pt-BR e `keep-alive` |
| **Tratamento de erros granular** | 6 tipos de exceção capturados individualmente em `safe_get()` |
| **Parsing de HTML** | `BeautifulSoup` para extração de formulários, campos `input`/`textarea` e atributos |
| **Manipulação de URLs** | `urlparse`, `urljoin`, `urlencode`, `parse_qs` para injeção precisa de payloads |
| **Type hints modernos** | `list[dict]`, `dict | None`, `from __future__ import annotations` (Python 3.10+ style) |
| **Arquitetura modular** | Cada módulo retorna `list[dict]` de findings consolidados no relatório final |
| **Saída colorida multiplataforma** | `colorama` com fallback gracioso para ambientes sem suporte a cores |
| **Consentimento interativo** | Prompt de autorização antes de iniciar qualquer teste |

---

## 📦 Dependências

| Pacote | Versão mínima | Propósito |
|---|---|---|
| `requests` | ≥ 2.31.0 | Requisições HTTP com gerenciamento de sessão |
| `beautifulsoup4` | ≥ 4.12.0 | Parsing e extração de dados de HTML |
| `colorama` | ≥ 0.4.6 | Cores no terminal (compatibilidade Windows) |

---

## 🚀 Instalação

**Pré-requisitos:** Python 3.8+

```bash
# Clone o repositório
git clone https://github.com/alexsander020/WebArmor.git
cd WebArmor

# Instale as dependências
pip install -r requirements.txt
```

---

## 💻 Como Usar

```bash
# Auditoria completa (todos os módulos)
python webarmor.py https://example.com

# Pular o teste de XSS (mais rápido)
python webarmor.py https://example.com --skip-xss

# Pular a descoberta de diretórios
python webarmor.py https://example.com --skip-discovery

# Customizar timeout por requisição
python webarmor.py https://example.com --timeout 30

# Combinações
python webarmor.py https://example.com --skip-xss --timeout 10
```

### Argumentos

| Argumento | Descrição | Padrão |
|---|---|---|
| `url` | URL alvo da auditoria | *obrigatório* |
| `--skip-xss` | Pula o módulo de XSS Refletido | `False` |
| `--skip-discovery` | Pula a descoberta de caminhos sensíveis | `False` |
| `--timeout` | Timeout em segundos por requisição | `15` |

---

## 📊 Exemplo de Output

```
🎯 Alvo: https://example.com
🤖 User-Agent: WebArmor-Audit-Bot/1.0
⏱ Timeout: 15s

⚠ Certifique-se de possuir autorização para testar este alvo.
  Deseja prosseguir? (S/n): s

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 🔍 MÓDULO 1 — Auditoria de Cabeçalhos HTTP (Security Hardening)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

 [INFO]  ✔ X-Frame-Options presente → SAMEORIGIN
 [ALTO]  ✖ Content-Security-Policy AUSENTE — CSP — Mitigação de XSS/Injeções
 [ALTO]  ✖ Strict-Transport-Security AUSENTE — HSTS — Forçar HTTPS

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 🔍 MÓDULO 2 — Vazamento de Informações
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

 [MÉDIO] Cabeçalho 'Server' expõe versão: Apache/2.4.51
 [MÉDIO] Caminho acessível (HTTP 200): https://example.com/robots.txt
 [BAIXO] Caminho existente mas bloqueado (HTTP 403): https://example.com/.git/

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 📋 RELATÓRIO FINAL — WebArmor v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Alvo          : https://example.com
  Duração       : 8.4 segundos
  Total achados : 5

  [ALTO]  (2 achados)
  • Cabeçalho ausente: Content-Security-Policy
  • Cabeçalho ausente: Strict-Transport-Security

  [MÉDIO] (2 achados)
  • Cabeçalho 'Server' → Apache/2.4.51
  • Caminho: /robots.txt (HTTP 200)

  [BAIXO] (1 achado)
  • Caminho: /.git/ (HTTP 403)

⚠ ATENÇÃO: 2 achado(s) de severidade ALTA detectado(s)!
```

---

## 🗺️ Roadmap

- [ ] **Exportação de relatório** — saída em `.json`, `.html` e `.pdf`
- [ ] **SQL Injection básico** — detecção de parâmetros vulneráveis a SQLi
- [ ] **CSRF Detection** — verificação de tokens CSRF em formulários
- [ ] **SSL/TLS Audit** — verificação de certificado, protocolos e cipher suites
- [ ] **Rate Limiting** — controle de requisições por segundo configurável
- [ ] **Modo silencioso** — flag `--quiet` para output apenas de findings

---

## ⚖️ Aviso Legal

> **Esta ferramenta é destinada EXCLUSIVAMENTE para uso em auditorias de segurança autorizadas e ambientes educacionais.**
>
> O uso contra sistemas sem autorização prévia e explícita do proprietário é **ILEGAL** e pode resultar em penalidades civis e criminais, conforme:
>
> - 🇧🇷 **Brasil:** Lei nº 12.737/2012 (Lei Carolina Dieckmann) e Marco Civil da Internet (Lei nº 12.965/2014)
> - 🇺🇸 **EUA:** Computer Fraud and Abuse Act (CFAA)
> - 🇪🇺 **UE:** Diretiva 2013/40/UE sobre ataques contra sistemas de informação
>
> O autor não se responsabiliza por qualquer uso indevido. Ao utilizar esta ferramenta, você declara possuir autorização formal para testar o alvo em questão.
>
> **USE COM RESPONSABILIDADE. HACKING ÉTICO É UM DEVER, NÃO UM CRIME.**

---

## 👤 Autor

**Alexsander Sudario Abreu**
Estudante de Ciência da Computação — FECAP, São Paulo

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/alexsander-sudario-0a793524a/)
[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat&logo=github&logoColor=white)](https://github.com/alexsander020)

---

<p align="center">
  <i>Veja também: <a href="https://github.com/alexsander020/AegisScan">⚡ AegisScan</a> — Scanner de portas TCP multithreaded</i>
</p>
