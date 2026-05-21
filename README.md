# 🛡️ WebArmor — Automated Web Security Audit Tool

<p align="center">
  <strong>Ferramenta de Auditoria de Segurança Web Automatizada</strong><br>
  <em>Projetada exclusivamente para auditorias autorizadas e fins educacionais.</em>
</p>

---

## ⚠️ Aviso Legal

> **Esta ferramenta é destinada EXCLUSIVAMENTE para uso em auditorias de segurança autorizadas e ambientes educacionais.**
> O uso contra sistemas sem autorização prévia e explícita do proprietário é **ILEGAL** e pode resultar em penalidades civis e criminais.
> O autor não se responsabiliza por qualquer uso indevido.

---

## 📋 Funcionalidades

### Módulo 1 — Auditoria de Cabeçalhos HTTP
Verifica a presença de cabeçalhos de segurança (Security Hardening):
- `X-Frame-Options` (Prevenção de Clickjacking)
- `X-Content-Type-Options` (Prevenção de MIME-sniffing)
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (CSP)
- `Referrer-Policy` (Controle de vazamento de URLs)

### Módulo 2 — Vazamento de Informações
- Detecta exposição de versões em cabeçalhos `Server` e `X-Powered-By`
- Realiza Content Directory Discovery em ~20 caminhos sensíveis comuns

### Módulo 3 — Teste de XSS Refletido (PoC)
- Detecta parâmetros de URL e campos de formulários HTML
- Injeta payload inofensivo de teste
- Verifica se o payload é refletido sem escape no HTML

---

## 🚀 Instalação

```bash
# Clone o repositório
git clone https://github.com/seu-usuario/WebArmor.git
cd WebArmor

# Instale as dependências
pip install -r requirements.txt
```

## 💻 Uso

```bash
# Auditoria completa
python webarmor.py https://example.com

# Pular teste de XSS
python webarmor.py https://example.com --skip-xss

# Pular descoberta de diretórios
python webarmor.py https://example.com --skip-discovery

# Customizar timeout
python webarmor.py https://example.com --timeout 30
```

## 🎨 Saída

As falhas são organizadas por severidade com cores no terminal:
- 🔵 `[INFORMAÇÃO]` — Informações e observações
- 🟢 `[BAIXO]` — Risco baixo
- 🟡 `[MÉDIO]` — Risco médio
- 🔴 `[ALTO]` — Risco alto (ação recomendada)

---

## 🔧 Dependências

| Pacote          | Versão Mínima | Propósito                          |
|-----------------|---------------|------------------------------------|
| `requests`      | ≥ 2.31.0      | Requisições HTTP                   |
| `beautifulsoup4`| ≥ 4.12.0      | Parsing de HTML                    |
| `colorama`      | ≥ 0.4.6       | Cores no terminal (Windows)        |

---

## 📄 Licença

Somente para uso educacional e auditorias de segurança autorizadas.
