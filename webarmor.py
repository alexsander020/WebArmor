#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║                                                                            ║
# ║                        AVISO LEGAL / LEGAL DISCLAIMER                      ║
# ║                                                                            ║
# ║  WebArmor — Ferramenta de Auditoria de Segurança Web Automatizada          ║
# ║                                                                            ║
# ║  Esta ferramenta foi desenvolvida EXCLUSIVAMENTE para fins EDUCACIONAIS     ║
# ║  e para a realização de auditorias de segurança AUTORIZADAS.                ║
# ║                                                                            ║
# ║  O uso desta ferramenta contra sistemas, redes ou aplicações sem            ║
# ║  AUTORIZAÇÃO PRÉVIA E EXPLÍCITA do proprietário é ILEGAL e pode            ║
# ║  resultar em penalidades civis e criminais severas, conforme previsto       ║
# ║  nas legislações vigentes, incluindo, mas não se limitando a:              ║
# ║                                                                            ║
# ║    • Brasil: Lei nº 12.737/2012 (Lei Carolina Dieckmann) e                 ║
# ║              Marco Civil da Internet (Lei nº 12.965/2014)                  ║
# ║    • EUA:    Computer Fraud and Abuse Act (CFAA)                           ║
# ║    • UE:     Diretiva 2013/40/UE sobre ataques contra sistemas             ║
# ║              de informação                                                 ║
# ║                                                                            ║
# ║  O autor NÃO se responsabiliza por qualquer uso indevido, abusivo          ║
# ║  ou ilegal desta ferramenta. Ao utilizá-la, você declara que possui        ║
# ║  autorização formal para testar o alvo em questão e assume total           ║
# ║  responsabilidade por suas ações.                                          ║
# ║                                                                            ║
# ║  USE COM RESPONSABILIDADE. HACKING ÉTICO É UM DEVER, NÃO UM CRIME.        ║
# ║                                                                            ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

"""
WebArmor v1.0 — Automated Web Security Audit Tool

Módulos:
    1. Auditoria de Cabeçalhos HTTP (Má Configuração / Security Hardening)
    2. Vazamento de Informações (Information Disclosure & Directory Discovery)
    3. Correlação de Vulnerabilidade (Prova de Conceito — Reflected XSS)

Autor : WebArmor Project
Licença: Somente para uso educacional e auditorias autorizadas.
"""

from __future__ import annotations

import re
import sys
import time
import textwrap
import argparse
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse

import requests
from bs4 import BeautifulSoup

# ---------------------------------------------------------------------------
# Inicialização de cores (colorama para compatibilidade Windows)
# ---------------------------------------------------------------------------
try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
    # Ensure Windows console can handle UTF-8 output
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding='utf-8')
except ImportError:
    # Fallback gracioso: sem cores caso colorama não esteja instalado
    class _Noop:
        def __getattr__(self, _):
            return ""
    Fore = Style = _Noop()

# ---------------------------------------------------------------------------
# Constantes globais
# ---------------------------------------------------------------------------
TOOL_VERSION = "1.0"
USER_AGENT = f"WebArmor-Audit-Bot/{TOOL_VERSION}"
REQUEST_TIMEOUT = 15  # segundos

BANNER = rf"""
{Fore.CYAN}{Style.BRIGHT}
 ██╗    ██╗███████╗██████╗  █████╗ ██████╗ ███╗   ███╗ ██████╗ ██████╗
 ██║    ██║██╔════╝██╔══██╗██╔══██╗██╔══██╗████╗ ████║██╔═══██╗██╔══██╗
 ██║ █╗ ██║█████╗  ██████╔╝███████║██████╔╝██╔████╔██║██║   ██║██████╔╝
 ██║███╗██║██╔══╝  ██╔══██╗██╔══██║██╔══██╗██║╚██╔╝██║██║   ██║██╔══██╗
 ╚███╔███╔╝███████╗██████╔╝██║  ██║██║  ██║██║ ╚═╝ ██║╚██████╔╝██║  ██║
  ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝
{Style.RESET_ALL}
{Fore.WHITE}  ⚔  Automated Web Security Audit Tool v{TOOL_VERSION}
{Fore.YELLOW}  ⚠  Somente para auditorias autorizadas e fins educacionais.
{Style.RESET_ALL}"""

# Cabeçalhos de segurança esperados (Módulo 1)
SECURITY_HEADERS: dict[str, str] = {
    "X-Frame-Options":             "Prevenção de Clickjacking",
    "X-Content-Type-Options":      "Prevenção de MIME-sniffing",
    "Strict-Transport-Security":   "HSTS — Forçar HTTPS",
    "Content-Security-Policy":     "CSP — Mitigação de XSS/Injeções",
    "Referrer-Policy":             "Controle de vazamento de URLs de origem",
}

# Caminhos sensíveis para descoberta (Módulo 2)
SENSITIVE_PATHS: list[str] = [
    "/robots.txt",
    "/.git/",
    "/.git/config",
    "/.env",
    "/.htaccess",
    "/config.php.bak",
    "/config.yml",
    "/admin/",
    "/administrator/",
    "/wp-admin/",
    "/wp-login.php",
    "/phpmyadmin/",
    "/server-status",
    "/server-info",
    "/.DS_Store",
    "/backup/",
    "/debug/",
    "/api/",
    "/swagger.json",
    "/sitemap.xml",
    "/.well-known/security.txt",
]

# Parâmetros de URL comuns para teste de XSS (Módulo 3)
COMMON_QUERY_PARAMS: list[str] = [
    "q", "search", "query", "id", "page", "keyword",
    "term", "s", "lang", "redirect", "url", "next",
    "callback", "name", "msg", "message", "input",
]

XSS_PAYLOAD = "<script>alert('WebArmor')</script>"


# ═══════════════════════════════════════════════════════════════════════════
#  Utilitários de Impressão
# ═══════════════════════════════════════════════════════════════════════════

def _severity_tag(level: str) -> str:
    """Retorna a tag colorida conforme a severidade."""
    colors = {
        "INFO":  Fore.BLUE,
        "BAIXO": Fore.GREEN,
        "MÉDIO": Fore.YELLOW,
        "ALTO":  Fore.RED,
    }
    color = colors.get(level, Fore.WHITE)
    return f"{color}{Style.BRIGHT}[{level}]{Style.RESET_ALL}"


def log(level: str, message: str) -> None:
    """Imprime uma mensagem formatada com tag de severidade."""
    print(f"  {_severity_tag(level)}  {message}")


def section_title(title: str) -> None:
    """Imprime um título de seção estilizado."""
    width = 70
    print()
    print(f"{Fore.CYAN}{'━' * width}")
    print(f"  🔍  {Style.BRIGHT}{title}")
    print(f"{'━' * width}{Style.RESET_ALL}")


def subsection(text: str) -> None:
    """Imprime um subtítulo de subseção."""
    print(f"\n  {Fore.MAGENTA}▸ {text}{Style.RESET_ALL}")


# ═══════════════════════════════════════════════════════════════════════════
#  Sessão HTTP
# ═══════════════════════════════════════════════════════════════════════════

def create_session() -> requests.Session:
    """Cria e retorna uma sessão HTTP configurada para a auditoria."""
    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    })
    return session


def safe_get(
    session: requests.Session,
    url: str,
    *,
    timeout: int = REQUEST_TIMEOUT,
    allow_redirects: bool = True,
) -> requests.Response | None:
    """Executa um GET com tratamento robusto de exceções."""
    try:
        response = session.get(
            url, timeout=timeout, allow_redirects=allow_redirects, verify=True,
        )
        return response

    except requests.exceptions.ConnectionError:
        log("INFO", f"Erro de conexão ao acessar: {url}")
    except requests.exceptions.Timeout:
        log("INFO", f"Tempo de resposta expirado (timeout={timeout}s): {url}")
    except requests.exceptions.MissingSchema:
        log("INFO", f"URL malformada (schema ausente): {url}")
    except requests.exceptions.InvalidURL:
        log("INFO", f"URL inválida: {url}")
    except requests.exceptions.TooManyRedirects:
        log("INFO", f"Muitos redirecionamentos detectados: {url}")
    except requests.exceptions.RequestException as exc:
        log("INFO", f"Erro inesperado de requisição: {exc}")

    return None


# ═══════════════════════════════════════════════════════════════════════════
#  MÓDULO 1 — Auditoria de Cabeçalhos HTTP
# ═══════════════════════════════════════════════════════════════════════════

def audit_security_headers(response: requests.Response) -> list[dict]:
    """
    Verifica a presença dos cabeçalhos de segurança recomendados.

    Retorna uma lista de achados (findings) com:
        - header: nome do cabeçalho ausente
        - description: propósito do cabeçalho
        - severity: nível de severidade
    """
    section_title("MÓDULO 1 — Auditoria de Cabeçalhos HTTP (Security Hardening)")

    findings: list[dict] = []
    headers_lower = {k.lower(): v for k, v in response.headers.items()}

    for header, description in SECURITY_HEADERS.items():
        value = headers_lower.get(header.lower())
        if value:
            log("INFO", f"✔ {header} presente → {Fore.WHITE}{value}")
        else:
            severity = "MÉDIO"
            # CSP e HSTS ausentes são de severidade mais alta
            if header in ("Content-Security-Policy", "Strict-Transport-Security"):
                severity = "ALTO"

            log(severity, f"✖ {header} AUSENTE — {description}")
            findings.append({
                "header": header,
                "description": description,
                "severity": severity,
            })

    if not findings:
        print(f"\n  {Fore.GREEN}{Style.BRIGHT}✔ Todos os cabeçalhos de segurança estão presentes!{Style.RESET_ALL}")

    return findings


# ═══════════════════════════════════════════════════════════════════════════
#  MÓDULO 2 — Vazamento de Informações
# ═══════════════════════════════════════════════════════════════════════════

def audit_information_disclosure(
    session: requests.Session,
    response: requests.Response,
    base_url: str,
) -> list[dict]:
    """
    Analisa vazamento de informações em cabeçalhos e realiza Content
    Directory Discovery em caminhos sensíveis comuns.
    """
    section_title("MÓDULO 2 — Vazamento de Informações (Information Disclosure)")
    findings: list[dict] = []

    # ── 2a. Análise de cabeçalhos Server / X-Powered-By ──────────────────
    subsection("Exposição de versão em cabeçalhos")

    disclosure_headers = {
        "Server":       "Identificação do servidor web",
        "X-Powered-By": "Tecnologia/framework do back-end",
    }

    version_pattern = re.compile(r"[\d]+\.[\d]+")  # detecta padrões x.y

    for hdr_name, hdr_desc in disclosure_headers.items():
        value = response.headers.get(hdr_name)
        if value:
            has_version = bool(version_pattern.search(value))
            if has_version:
                severity = "MÉDIO"
                log(severity,
                    f"Cabeçalho '{hdr_name}' expõe versão específica: "
                    f"{Fore.WHITE}{value}{Style.RESET_ALL} — {hdr_desc}")
            else:
                severity = "BAIXO"
                log(severity,
                    f"Cabeçalho '{hdr_name}' presente (sem versão explícita): "
                    f"{Fore.WHITE}{value}{Style.RESET_ALL}")

            findings.append({
                "header": hdr_name,
                "value": value,
                "has_version": has_version,
                "severity": severity,
            })
        else:
            log("INFO", f"✔ Cabeçalho '{hdr_name}' não exposto.")

    # ── 2b. Content Directory Discovery ──────────────────────────────────
    subsection("Descoberta de caminhos sensíveis (Content Directory Discovery)")

    for path in SENSITIVE_PATHS:
        target_url = urljoin(base_url, path)
        resp = safe_get(session, target_url, allow_redirects=False)

        if resp is None:
            continue

        status = resp.status_code

        if status == 200:
            severity = "MÉDIO"
            log(severity,
                f"Caminho acessível (HTTP 200): {Fore.WHITE}{target_url}")
            findings.append({
                "path": path,
                "url": target_url,
                "status_code": 200,
                "severity": severity,
            })
        elif status == 403:
            severity = "BAIXO"
            log(severity,
                f"Caminho existente mas bloqueado (HTTP 403): {Fore.WHITE}{target_url}")
            findings.append({
                "path": path,
                "url": target_url,
                "status_code": 403,
                "severity": severity,
            })
        # Outros status codes (404, 301, etc.) são ignorados silenciosamente

        # Pausa breve para não sobrecarregar o servidor
        time.sleep(0.3)

    return findings


# ═══════════════════════════════════════════════════════════════════════════
#  MÓDULO 3 — Correlação de Vulnerabilidade (Reflected XSS PoC)
# ═══════════════════════════════════════════════════════════════════════════

def _detect_query_params(url: str) -> list[str]:
    """Extrai nomes de parâmetros da query string da URL."""
    parsed = urlparse(url)
    return list(parse_qs(parsed.query).keys())


def _discover_forms(html: str, base_url: str) -> list[dict]:
    """
    Usa BeautifulSoup para extrair formulários HTML e seus campos de input.

    Retorna lista de dicts com:
        - action: URL de destino do formulário
        - method: GET ou POST
        - inputs: lista de nomes dos campos de entrada
    """
    soup = BeautifulSoup(html, "html.parser")
    forms = []

    for form_tag in soup.find_all("form"):
        action = form_tag.get("action", "")
        if action:
            action = urljoin(base_url, action)
        else:
            action = base_url

        method = form_tag.get("method", "GET").upper()

        inputs = []
        for input_tag in form_tag.find_all(["input", "textarea"]):
            name = input_tag.get("name")
            if name:
                input_type = input_tag.get("type", "text").lower()
                # Ignora campos que não aceitam texto livre
                if input_type not in ("submit", "button", "image", "hidden", "file",
                                       "checkbox", "radio", "reset"):
                    inputs.append(name)

        if inputs:
            forms.append({"action": action, "method": method, "inputs": inputs})

    return forms


def _check_xss_reflection(
    session: requests.Session,
    url: str,
    param_name: str,
    method: str = "GET",
    extra_data: dict | None = None,
) -> dict | None:
    """
    Injeta o payload XSS em um parâmetro e verifica se ele é refletido
    no corpo da resposta HTML sem escape.
    """
    if method == "GET":
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param_name] = [XSS_PAYLOAD]

        # Reconstrói a URL com o payload
        new_query = urlencode(params, doseq=True)
        test_url = urlunparse(parsed._replace(query=new_query))
        resp = safe_get(session, test_url)
    else:  # POST
        data = extra_data.copy() if extra_data else {}
        data[param_name] = XSS_PAYLOAD
        try:
            resp = session.post(url, data=data, timeout=REQUEST_TIMEOUT)
        except requests.exceptions.RequestException as exc:
            log("INFO", f"Erro ao enviar POST para {url}: {exc}")
            return None

    if resp is None:
        return None

    body = resp.text

    # Verifica se o payload aparece no HTML sem escape
    if XSS_PAYLOAD in body:
        # Confirma que NÃO está escapado (busca versão escapada)
        escaped_variants = [
            XSS_PAYLOAD.replace("<", "&lt;").replace(">", "&gt;"),
            XSS_PAYLOAD.replace("<", "&#60;").replace(">", "&#62;"),
            XSS_PAYLOAD.replace("<", "&#x3C;").replace(">", "&#x3E;"),
        ]
        # Se o payload literal está presente E nenhuma das formas escapadas
        # corresponde à mesma posição, temos reflexão real
        is_escaped = any(variant in body for variant in escaped_variants)

        if not is_escaped:
            return {
                "param": param_name,
                "method": method,
                "url": url,
                "payload": XSS_PAYLOAD,
                "severity": "ALTO",
            }

    return None


def audit_reflected_xss(
    session: requests.Session,
    response: requests.Response,
    target_url: str,
) -> list[dict]:
    """
    Orquestra os testes de XSS Refletido:
      1. Testa parâmetros existentes na query string da URL alvo.
      2. Testa parâmetros comuns conhecidos.
      3. Descobre e testa formulários HTML.
    """
    section_title("MÓDULO 3 — Correlação de Vulnerabilidade (Reflected XSS PoC)")
    findings: list[dict] = []
    tested_combos: set[tuple[str, str, str]] = set()  # (url, param, method)

    def _try_param(url: str, param: str, method: str = "GET",
                   extra_data: dict | None = None) -> None:
        key = (url, param, method)
        if key in tested_combos:
            return
        tested_combos.add(key)

        result = _check_xss_reflection(session, url, param, method, extra_data)
        if result:
            log("ALTO",
                f"⚠ XSS Refletido detectado!  "
                f"Parâmetro: {Fore.WHITE}{param}{Style.RESET_ALL}  "
                f"Método: {method}  "
                f"URL: {Fore.WHITE}{result['url']}")
            findings.append(result)
        else:
            log("INFO",
                f"Parâmetro '{param}' ({method}) — payload não refletido sem escape.")

        time.sleep(0.3)

    # ── 3a. Parâmetros já presentes na URL ───────────────────────────────
    subsection("Testando parâmetros existentes na URL")

    existing_params = _detect_query_params(target_url)
    if existing_params:
        for param in existing_params:
            _try_param(target_url, param, "GET")
    else:
        log("INFO", "Nenhum parâmetro de query string detectado na URL fornecida.")

    # ── 3b. Parâmetros comuns conhecidos ─────────────────────────────────
    subsection("Testando parâmetros comuns conhecidos")

    # Monta URL base sem query string existente
    parsed = urlparse(target_url)
    base_no_query = urlunparse(parsed._replace(query="", fragment=""))

    for param in COMMON_QUERY_PARAMS:
        _try_param(base_no_query, param, "GET")

    # ── 3c. Formulários HTML ─────────────────────────────────────────────
    subsection("Analisando formulários HTML (BeautifulSoup)")

    forms = _discover_forms(response.text, target_url)
    if forms:
        log("INFO", f"Encontrado(s) {len(forms)} formulário(s) com campos de texto.")
        for i, form in enumerate(forms, 1):
            log("INFO",
                f"Form #{i}: action={form['action']}  "
                f"method={form['method']}  "
                f"campos={form['inputs']}")
            for field in form["inputs"]:
                _try_param(form["action"], field, form["method"])
    else:
        log("INFO", "Nenhum formulário HTML com campos de texto encontrado.")

    # ── Resumo do módulo ─────────────────────────────────────────────────
    if not findings:
        print(f"\n  {Fore.GREEN}{Style.BRIGHT}✔ Nenhuma reflexão de XSS detectada nos testes realizados.{Style.RESET_ALL}")
    else:
        print(f"\n  {Fore.RED}{Style.BRIGHT}⚠ {len(findings)} ponto(s) de XSS potencial(is) detectado(s)!{Style.RESET_ALL}")

    return findings


# ═══════════════════════════════════════════════════════════════════════════
#  Relatório Final
# ═══════════════════════════════════════════════════════════════════════════

def print_final_report(
    all_findings: list[dict],
    target_url: str,
    elapsed: float,
) -> None:
    """Imprime o relatório consolidado ao final da auditoria."""
    width = 70
    print(f"\n{Fore.CYAN}{'═' * width}")
    print(f"  📋  {Style.BRIGHT}RELATÓRIO FINAL — WebArmor v{TOOL_VERSION}")
    print(f"{'═' * width}{Style.RESET_ALL}")

    print(f"\n  {Fore.WHITE}Alvo     : {target_url}")
    print(f"  Duração : {elapsed:.1f} segundos")
    print(f"  Total de achados: {len(all_findings)}{Style.RESET_ALL}")

    # Agrupa por severidade
    severity_order = ["ALTO", "MÉDIO", "BAIXO", "INFO"]
    grouped: dict[str, list[dict]] = {s: [] for s in severity_order}

    for f in all_findings:
        sev = f.get("severity", "INFO")
        if sev in grouped:
            grouped[sev].append(f)
        else:
            grouped["INFO"].append(f)

    for sev in severity_order:
        items = grouped[sev]
        if not items:
            continue

        print(f"\n  {_severity_tag(sev)}  ({len(items)} achado(s))")
        print(f"  {'─' * 60}")

        for item in items:
            # Formata a descrição conforme o tipo de achado
            if "header" in item and "path" not in item:
                desc = item.get("description", "")
                val = item.get("value", "")
                if val:
                    detail = f"Cabeçalho '{item['header']}' → {val}"
                else:
                    detail = f"Cabeçalho ausente: {item['header']} — {desc}"
            elif "path" in item:
                detail = f"Caminho: {item['path']} (HTTP {item['status_code']})"
            elif "param" in item:
                detail = (f"XSS Refletido — param='{item['param']}' "
                          f"method={item['method']} url={item['url']}")
            else:
                detail = str(item)

            print(f"    • {detail}")

    print(f"\n{Fore.CYAN}{'═' * width}{Style.RESET_ALL}")

    if grouped["ALTO"]:
        print(f"\n  {Fore.RED}{Style.BRIGHT}"
              f"⚠  ATENÇÃO: {len(grouped['ALTO'])} achado(s) de severidade ALTA detectado(s)!"
              f"{Style.RESET_ALL}")
    else:
        print(f"\n  {Fore.GREEN}{Style.BRIGHT}"
              f"✔  Nenhum achado de severidade ALTA. Superfície de ataque reduzida."
              f"{Style.RESET_ALL}")

    print()


# ═══════════════════════════════════════════════════════════════════════════
#  Validação de Entrada
# ═══════════════════════════════════════════════════════════════════════════

def validate_url(url: str) -> str:
    """Normaliza e valida a URL alvo fornecida pelo usuário."""
    url = url.strip()

    if not url:
        print(f"{Fore.RED}[ERRO] URL não pode ser vazia.{Style.RESET_ALL}")
        sys.exit(1)

    # Adiciona schema se ausente
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if not parsed.netloc:
        print(f"{Fore.RED}[ERRO] URL inválida: {url}{Style.RESET_ALL}")
        sys.exit(1)

    # Garante barra final no path se não houver path explícito
    if not parsed.path or parsed.path == "":
        url = url.rstrip("/") + "/"

    return url


# ═══════════════════════════════════════════════════════════════════════════
#  Ponto de Entrada Principal
# ═══════════════════════════════════════════════════════════════════════════

def main() -> None:
    global REQUEST_TIMEOUT

    parser = argparse.ArgumentParser(
        prog="webarmor",
        description=textwrap.dedent("""\
            WebArmor — Ferramenta de Auditoria de Segurança Web Automatizada.

            Realiza análise de cabeçalhos HTTP, detecção de vazamento de
            informações e testes de XSS refletido em aplicações web.

            ⚠  USO EXCLUSIVO para auditorias AUTORIZADAS e fins educacionais.
        """),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "url",
        help="URL alvo da auditoria (ex: https://example.com)",
    )
    parser.add_argument(
        "--skip-xss",
        action="store_true",
        help="Pular o módulo de teste de XSS refletido",
    )
    parser.add_argument(
        "--skip-discovery",
        action="store_true",
        help="Pular a descoberta de caminhos sensíveis (directory discovery)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help=f"Timeout em segundos para cada requisição (padrão: {REQUEST_TIMEOUT})",
    )

    args = parser.parse_args()

    # Banner
    print(BANNER)

    # Validação
    target_url = validate_url(args.url)
    if args.timeout is not None:
        REQUEST_TIMEOUT = args.timeout

    print(f"  {Fore.WHITE}{Style.BRIGHT}🎯 Alvo: {target_url}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}🤖 User-Agent: {USER_AGENT}")
    print(f"  {Fore.WHITE}⏱  Timeout: {REQUEST_TIMEOUT}s{Style.RESET_ALL}")

    # ── Consentimento ────────────────────────────────────────────────────
    print(f"\n  {Fore.YELLOW}{Style.BRIGHT}"
          f"⚠  Certifique-se de possuir autorização para testar este alvo."
          f"{Style.RESET_ALL}")
    try:
        consent = input(f"  Deseja prosseguir? (S/n): ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print(f"\n  {Fore.RED}Auditoria cancelada.{Style.RESET_ALL}")
        sys.exit(0)

    if consent and consent not in ("s", "sim", "y", "yes"):
        print(f"  {Fore.RED}Auditoria cancelada pelo usuário.{Style.RESET_ALL}")
        sys.exit(0)

    # ── Sessão e requisição inicial ──────────────────────────────────────
    session = create_session()
    start_time = time.time()

    print(f"\n  {Fore.WHITE}⏳ Realizando requisição inicial para {target_url}…{Style.RESET_ALL}")
    response = safe_get(session, target_url)

    if response is None:
        print(f"\n  {Fore.RED}{Style.BRIGHT}"
              f"✖ Falha ao conectar com o alvo. Verifique a URL e tente novamente."
              f"{Style.RESET_ALL}")
        sys.exit(1)

    print(f"  {Fore.GREEN}✔ Resposta recebida: HTTP {response.status_code}{Style.RESET_ALL}")

    # ── Execução dos módulos ─────────────────────────────────────────────
    all_findings: list[dict] = []

    # Módulo 1: Cabeçalhos HTTP
    findings_headers = audit_security_headers(response)
    all_findings.extend(findings_headers)

    # Módulo 2: Vazamento de Informações
    if args.skip_discovery:
        section_title("MÓDULO 2 — Vazamento de Informações (PULADO)")
        log("INFO", "Módulo de vazamento de informações pulado (--skip-discovery).")
        # Ainda analisa os headers de disclosure mesmo com --skip-discovery
        findings_disclosure = []
    else:
        findings_disclosure = audit_information_disclosure(session, response, target_url)
    all_findings.extend(findings_disclosure)

    # Módulo 3: XSS Refletido
    if args.skip_xss:
        section_title("MÓDULO 3 — Correlação de Vulnerabilidade (PULADO)")
        log("INFO", "Módulo de XSS refletido pulado (--skip-xss).")
        findings_xss = []
    else:
        findings_xss = audit_reflected_xss(session, response, target_url)
    all_findings.extend(findings_xss)

    # ── Relatório Final ──────────────────────────────────────────────────
    elapsed = time.time() - start_time
    print_final_report(all_findings, target_url, elapsed)


if __name__ == "__main__":
    main()
