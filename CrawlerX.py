"""
CrawlerX.py — Recon pasivo de versión PHP (ejemplo didáctico)
Con soporte opcional para fuentes pasivas estrictas: CT (crt.sh), Shodan InternetDB y DNS.

Uso:
    python CrawlerX.py https://ejemplo.com --max-pages 20
    python CrawlerX.py https://ejemplo.com --ct --dns
    python CrawlerX.py https://ejemplo.com --shodan --ct --dns --output reporte.json
"""

import argparse
import re
import sys
import time
import random
import logging
import json
import csv
import socket
from collections import deque
from urllib.parse import (
    urlparse, urljoin, urlunparse, parse_qsl, urlencode,
)
from urllib.robotparser import RobotFileParser

import requests
import urllib3
from bs4 import BeautifulSoup
from packaging import version

# ---------------------------------------------------------------------------
# Configuración (sin cambios)
# ---------------------------------------------------------------------------

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) "
    "Gecko/20100101 Firefox/121.0",
]

SAFE_BRANCHES = {
    "8.5": "8.5.12",
    "8.4": "8.4.27",
    "8.3": "8.3.36",
    "8.2": "8.2.35",
}

IGNORE_EXTENSIONS = (
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".css", ".js",
    ".zip", ".rar", ".7z", ".mp4", ".mp3", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".webp", ".avif",
)

TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid", "yclid", "_ga", "_gl",
}

PHP_PATTERNS = [
    re.compile(r"PHP/(\d+\.\d+\.\d+)", re.I),
    re.compile(r"PHP\s+Version\s+(\d+\.\d+\.\d+)", re.I),
    re.compile(r"\bPHP\s+(\d+\.\d+\.\d+)\b", re.I),
]

MAX_BODY_BYTES = 512 * 1024
REQUEST_TIMEOUT = 10
MAX_RETRIES = 2

WAF_SIGNATURES = {
    "Cloudflare": {
        "headers": {"cf-ray": None, "cf-mitigated": "challenge"},
        "cookies": "__cf_bm",
        "server": "cloudflare",
    },
    "Akamai": {
        "headers": {"x-akamai-transformed": None},
        "cookies": None,
        "server": "akamai",
    },
    "Sucuri": {
        "headers": {"x-sucuri-id": None},
        "cookies": None,
        "server": "sucuri",
    },
    "Incapsula": {
        "headers": {},
        "cookies": ["incap_ses", "visid_incap"],
        "server": None,
    },
    "F5 BIG-IP": {
        "headers": {"x-wa-info": None},
        "cookies": "bigipserver",
        "server": None,
    },
    "AWS WAF": {
        "headers": {"x-amzn-waf-action": None, "x-amzn-waf-request-id": None},
        "cookies": None,
        "server": None,
    },
}

log = logging.getLogger("spider")

# ---------------------------------------------------------------------------
# Utilidades (sin cambios)
# ---------------------------------------------------------------------------

def human_delay(min_sec: float = 1.5, max_sec: float = 4.0) -> None:
    time.sleep(random.uniform(min_sec, max_sec))

def get_headers(referer: str | None = None) -> dict:
    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-User": "?1",
        "Sec-Fetch-Dest": "document",
    }
    if referer:
        headers["Referer"] = referer
        headers["Sec-Fetch-Site"] = "same-origin"
    else:
        headers["Sec-Fetch-Site"] = "none"
    return headers

def clean_url(parsed) -> str:
    q = [
        (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS
    ]
    return urlunparse(parsed._replace(query=urlencode(q), fragment=""))

def check_vulnerability(php_ver: str | None) -> str:
    if not php_ver:
        return "No determinada"
    try:
        v = version.parse(php_ver)
    except Exception:
        return "Error de parsing"

    branch = f"{v.major}.{v.minor}"
    if branch in SAFE_BRANCHES:
        patched = version.parse(SAFE_BRANCHES[branch])
        if v < patched:
            return f"VULNERABLE (parcheado en {SAFE_BRANCHES[branch]})"
        return "SEGURA (rama soportada)"

    if v.major < 8 or (v.major == 8 and v.minor < 2):
        return "CRÍTICA (EOL, sin soporte)"
    return "REVISAR (rama no catalogada)"

def extract_php_version(resp: requests.Response) -> str | None:
    for h in ("X-Powered-By", "Server", "Via"):
        value = resp.headers.get(h, "")
        for pat in PHP_PATTERNS:
            m = pat.search(value)
            if m:
                return m.group(1)

    body = resp.text[:MAX_BODY_BYTES]
    for pat in PHP_PATTERNS:
        m = pat.search(body)
        if m:
            return m.group(1)
    return None

def is_html(resp: requests.Response) -> bool:
    ctype = resp.headers.get("Content-Type", "").lower()
    return ctype.startswith("text/html") or ctype.startswith("application/xhtml")

def detect_waf(resp: requests.Response) -> str | None:
    h = {k.lower(): (v or "").lower() for k, v in resp.headers.items()}
    cookie = h.get("set-cookie", "")
    server = h.get("server", "")

    for waf_name, sig in WAF_SIGNATURES.items():
        for header, expected in sig.get("headers", {}).items():
            if header not in h:
                continue
            if expected is None or expected in h[header]:
                return waf_name
        cookie_sig = sig.get("cookies")
        if cookie_sig:
            if isinstance(cookie_sig, str):
                cookie_sig = [cookie_sig]
            if any(c in cookie for c in cookie_sig):
                return waf_name
        server_sig = sig.get("server")
        if server_sig and server_sig in server:
            return waf_name
    return None

def fetch(session: requests.Session, url: str, referer: str | None) -> requests.Response | None:
    for attempt in range(MAX_RETRIES + 1):
        try:
            r = session.get(url, headers=get_headers(referer), timeout=REQUEST_TIMEOUT)
            if r.status_code in (429, 500, 502, 503, 504) and attempt < MAX_RETRIES:
                wait = 2 ** attempt + random.uniform(0, 1)
                log.warning("HTTP %s en %s, reintento en %.1fs", r.status_code, url, wait)
                time.sleep(wait)
                continue
            if r.status_code in (200, 403, 503):
                waf = detect_waf(r)
                if waf:
                    if r.status_code == 200:
                        log.info("WAF %s presente (posible challenge JS)", waf)
                    else:
                        log.warning("¡ALERTA! WAF detectado: %s. El escaneo podría estar bloqueado (HTTP %s).", waf, r.status_code)
                elif r.status_code in (403, 503):
                    log.warning("HTTP %s. Posible bloqueo sin WAF identificado.", r.status_code)
            return r
        except requests.exceptions.RequestException as e:
            if attempt < MAX_RETRIES:
                time.sleep(2 ** attempt)
                continue
            log.error("Error de red en %s: %s", url, e)
            return None
    return None

def load_robots(session: requests.Session, base_url: str) -> RobotFileParser:
    rp = RobotFileParser()
    robots_url = urljoin(base_url, "/robots.txt")
    try:
        r = session.get(robots_url, headers=get_headers(), timeout=REQUEST_TIMEOUT)
        if r.status_code == 200:
            rp.parse(r.text.splitlines())
        else:
            rp.allow_all = True
    except requests.exceptions.RequestException:
        rp.allow_all = True
    return rp

# ===========================================================================
# [PARCHE 1] Fuentes pasivas estrictas (opcionales)
# ===========================================================================

def passive_ct_lookup(domain: str) -> list[str]:
    """
    Consulta crt.sh (Certificate Transparency) sin API key.
    Devuelve lista de subdominios únicos.
    Si crt.sh falla, devuelve lista vacía y loguea warning.
    """
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        # crt.sh es lento y a veces devuelve 502; timeout generoso
        r = requests.get(url, timeout=25, headers={"User-Agent": "CrawlerX-PoC/1.0"})
        if r.status_code != 200:
            log.warning("[CT] crt.sh devolvió HTTP %s, se omite esta fuente", r.status_code)
            return []
        data = r.json()
        for entry in data:
            name = entry.get("name_value", "")
            for line in name.split("\n"):
                clean = line.strip().lstrip("*.")
                if clean and clean.endswith(domain):
                    subdomains.add(clean)
        log.info("[CT] %d subdominios encontrados vía crt.sh", len(subdomains))
    except requests.exceptions.Timeout:
        log.warning("[CT] Timeout consultando crt.sh (servicio frecuentemente saturado)")
    except requests.exceptions.RequestException as e:
        log.warning("[CT] Error de red consultando crt.sh: %s", e)
    except (ValueError, KeyError) as e:
        log.warning("[CT] Error parseando JSON de crt.sh: %s", e)
    return sorted(subdomains)

def passive_shodan_lookup(ip: str) -> dict:
    """
    Consulta Shodan InternetDB (sin API key).
    Devuelve dict con ports, vulns, cpes, hostnames.
    """
    try:
        r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
        if r.status_code == 404:
            log.debug("[Shodan] IP %s no está en el índice de InternetDB", ip)
            return {}
        if r.status_code != 200:
            log.warning("[Shodan] InternetDB devolvió HTTP %s para %s", r.status_code, ip)
            return {}
        data = r.json()
        log.info("[Shodan] %s: %d puertos, %d vulns",
                 ip, len(data.get("ports", [])), len(data.get("vulns", [])))
        return data
    except requests.exceptions.RequestException as e:
        log.warning("[Shodan] Error consultando InternetDB: %s", e)
        return {}

def passive_dns_resolve(hostname: str) -> list[str]:
    """
    Resuelve un hostname a IPv4 usando socket (stdlib, sin dependencias).
    No envía tráfico al objetivo: consulta al resolver local.
    """
    try:
        _, _, ips = socket.gethostbyname_ex(hostname)
        return ips
    except (socket.gaierror, socket.herror):
        return []

def enrich_with_passive_sources(start_url: str, use_ct: bool, use_shodan: bool, use_dns: bool) -> dict:
    """
    Ejecuta las fuentes pasivas solicitadas y devuelve un dict de enriquecimiento.
    No modifica el flujo del spider; solo aporta contexto adicional.
    """
    enrichment = {"ct_subdomains": [], "shodan": {}, "dns": {}}
    parsed = urlparse(start_url)
    domain = parsed.netloc.split(":")[0]  # quitar puerto si lo hay

    if use_ct:
        log.info("[CT] Consultando Certificate Transparency para %s...", domain)
        enrichment["ct_subdomains"] = passive_ct_lookup(domain)

    # Resolver el dominio principal a IP para Shodan
    main_ips = passive_dns_resolve(domain)
    enrichment["dns"][domain] = main_ips
    log.info("[DNS] %s -> %s", domain, main_ips if main_ips else "sin resolución")

    if use_dns and enrichment["ct_subdomains"]:
        log.info("[DNS] Resolviendo %d subdominios descubiertos...", len(enrichment["ct_subdomains"]))
        for sub in enrichment["ct_subdomains"]:
            ips = passive_dns_resolve(sub)
            if ips:
                enrichment["dns"][sub] = ips

    if use_shodan and main_ips:
        log.info("[Shodan] Consultando InternetDB para la IP principal %s...", main_ips[0])
        enrichment["shodan"] = passive_shodan_lookup(main_ips[0])

    return enrichment

# ===========================================================================
# Spider (sin cambios en la lógica principal)
# ===========================================================================

def spider_website(start_url: str, max_pages: int = 15, verify_tls: bool = True,
                   ignore_robots: bool = False, use_ct: bool = False,
                   use_shodan: bool = False, use_dns: bool = False) -> dict:
    if not start_url.startswith(("http://", "https://")):
        start_url = "https://" + start_url

    base = urlparse(start_url)
    base_domain = base.netloc

    # [PARCHE 1] Enriquecimiento pasivo ANTES del spider (no bloqueante)
    enrichment = {}
    if use_ct or use_shodan or use_dns:
        enrichment = enrich_with_passive_sources(start_url, use_ct, use_shodan, use_dns)

    session = requests.Session()
    session.verify = verify_tls
    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.warning("Verificación TLS deshabilitada: solo para entornos controlados")

    if ignore_robots:
        log.warning("¡Atención! Ignorando robots.txt por petición del usuario (Modo Laboratorio)")
        robots = RobotFileParser()
        robots.allow_all = True
    else:
        robots = load_robots(session, start_url)

    queue = deque([(start_url, None)])
    seen = {start_url}
    results = []
    pages_scanned = 0

    log.info("Iniciando spider en %s (máx %d páginas)", start_url, max_pages)

    while queue and pages_scanned < max_pages:
        current_url, referer = queue.popleft()

        if not robots.can_fetch("*", current_url):
            log.info("robots.txt prohíbe %s, se omite", current_url)
            continue

        pages_scanned += 1
        log.info("(%d/%d) %s", pages_scanned, max_pages, current_url)

        resp = fetch(session, current_url, referer)
        if resp is None:
            continue
        if resp.status_code != 200:
            log.info("  HTTP %s, se ignora", resp.status_code)
            continue
        if not is_html(resp):
            log.info("  Content-Type no HTML, se ignora")
            continue

        php_ver = extract_php_version(resp)
        if php_ver:
            status = check_vulnerability(php_ver)
            log.info("  PHP %s -> %s", php_ver, status)
            results.append({
                "url": current_url,
                "php_version": php_ver,
                "status": status,
                "source": "header_or_body",
            })
        else:
            log.debug("  Sin rastro de PHP")

        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.find_all("a", href=True):
            full = urljoin(current_url, a["href"])
            p = urlparse(full)

            if p.scheme not in ("http", "https"):
                continue
            if p.netloc != base_domain:
                continue
            if p.path.lower().endswith(IGNORE_EXTENSIONS):
                continue

            clean = clean_url(p)
            if clean in seen:
                continue

            seen.add(clean)
            queue.append((clean, current_url))

        human_delay()

    summary = {
        "start_url": start_url,
        "pages_scanned": pages_scanned,
        "pending": len(queue),
        "findings": results,
    }
    # [PARCHE 1] Añadir enriquecimiento al resumen si existe
    if enrichment:
        summary["passive_enrichment"] = enrichment
    return summary

# ---------------------------------------------------------------------------
# Exportación (extendida para incluir enriquecimiento)
# ---------------------------------------------------------------------------

def export_results(summary: dict, output_file: str):
    findings = summary["findings"]

    if not findings and not summary.get("passive_enrichment"):
        print("\n[!] No hay hallazgos para exportar.")
        return

    if output_file.endswith(".json"):
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=4, ensure_ascii=False)
        print(f"\n[+] Resultados exportados a JSON: {output_file}")

    elif output_file.endswith(".csv"):
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["url", "php_version", "status", "source"])
            writer.writeheader()
            writer.writerows(findings)
        print(f"\n[+] Hallazgos exportados a CSV: {output_file}")
        if summary.get("passive_enrichment"):
            print("[!] Nota: el enriquecimiento pasivo solo se incluye completo en JSON.")
    else:
        print("\n[-] Error: La extensión del archivo debe ser .json o .csv")

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="CrawlerX: Spider pasivo para detectar versión de PHP."
    )
    parser.add_argument("url", help="URL inicial, p.ej. https://ejemplo.com/")
    parser.add_argument("--max-pages", type=int, default=15, help="Máximo de páginas (default 15)")
    parser.add_argument("--insecure", action="store_true", help="Desactiva verificación TLS")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Archivo de salida (reporte.json o reporte.csv)")
    parser.add_argument("--ignore-robots", action="store_true",
                        help="Ignora robots.txt (SOLO LABORATORIOS)")
    # [PARCHE 1] Nuevos flags pasivos
    parser.add_argument("--ct", action="store_true",
                        help="Consultar Certificate Transparency (crt.sh) para subdominios")
    parser.add_argument("--shodan", action="store_true",
                        help="Consultar Shodan InternetDB para la IP del dominio")
    parser.add_argument("--dns", action="store_true",
                        help="Resolver subdominios (requiere --ct) y dominio principal")
    parser.add_argument("-v", "--verbose", action="store_true", help="Log detallado")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )

    summary = spider_website(
        args.url,
        max_pages=args.max_pages,
        verify_tls=not args.insecure,
        ignore_robots=args.ignore_robots,
        use_ct=args.ct,
        use_shodan=args.shodan,
        use_dns=args.dns,
    )

    print("\n" + "=" * 60)
    print("Resumen del escaneo")
    print("=" * 60)
    print(f"URL inicial       : {summary['start_url']}")
    print(f"Páginas visitadas : {summary['pages_scanned']}")
    print(f"Pendientes        : {summary['pending']}")
    print(f"Hallazgos PHP     : {len(summary['findings'])}")
    for f in summary["findings"]:
        print(f"  - {f['url']}\n      PHP {f['php_version']} -> {f['status']}")

    if summary.get("passive_enrichment"):
        pe = summary["passive_enrichment"]
        print(f"\nSubdominios (CT)  : {len(pe.get('ct_subdomains', []))}")
        if pe.get("shodan"):
            print(f"Shodan (IP)       : puertos={pe['shodan'].get('ports', [])}, "
                  f"vulns={pe['shodan'].get('vulns', [])}")
        if pe.get("dns"):
            resolved = sum(1 for v in pe["dns"].values() if v)
            print(f"DNS resueltos     : {resolved}/{len(pe['dns'])}")

    print("=" * 60)

    if args.output:
        export_results(summary, args.output)

    return 0

if __name__ == "__main__":
    sys.exit(main())
