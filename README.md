# Crawler_php

# CrawlerX

> Script didáctico de reconocimiento pasivo para detectar la versión de PHP expuesta por un sitio web, con enriquecimiento opcional mediante fuentes pasivas de inteligencia (Certificate Transparency, Shodan InternetDB y DNS).

---

## ⚠️ Descargo de responsabilidad

Este proyecto tiene **fines exclusivamente académicos y educativos**. Su objetivo es comprender el ciclo de vida de PHP, los mecanismos de exposición de versión (cabeceras HTTP y cuerpo de respuesta) y la integración de fuentes pasivas de inteligencia como apoyo al triaje inicial.

**No debe utilizarse contra sistemas sin autorización expresa del propietario.** El uso indebido de esta herramienta puede infringir leyes locales e internacionales. El autor no se hace responsable del mal uso que terceros puedan hacer del código.

El script **no pretende ser exhaustivo** ni cubrir la totalidad de los requerimientos de un proceso de reconocimiento profesional; es probable que presente limitaciones de diseño, cobertura y precisión.

---

## 📋 Características

- **Spidering respetuoso**: respeta `robots.txt` (opcionalmente ignorable en laboratorio), aplica delays humanos aleatorios y rota User-Agents.
- **Extracción de versión PHP** desde:
  - Cabeceras HTTP (`X-Powered-By`, `Server`, `Via`).
  - Cuerpo de la respuesta (regex sobre `PHP/x.y.z`).
- **Clasificación de riesgo** comparando contra ramas seguras conocidas (`VULNERABLE`, `SEGURA`, `CRÍTICA/EOL`, `REVISAR`).
- **Detección de WAF** por firmas: Cloudflare, Akamai, Sucuri, Incapsula, F5 BIG-IP y AWS WAF.
- **Fuentes pasivas estrictas** (opcionales, sin tocar al objetivo):
  - **Certificate Transparency** vía [crt.sh](https://crt.sh).
  - **Shodan InternetDB** (sin API key).
  - **DNS** (resolución local vía `socket`).
- **Exportación** de resultados a JSON (completo, con enriquecimiento) o CSV (solo hallazgos).
- **CLI** con flags claros y logging configurable.

---

## 🔧 Requisitos

- Python 3.10 o superior (por el uso de `str | None` en type hints).
- Dependencias de terceros:

```bash
pip install requests beautifulsoup4 packaging urllib3



🚀 Instalación
bash
git clone https://github.com/TU_USUARIO/CrawlerX.git
cd CrawlerX
pip install -r requirements.txt



# Escaneo básico
python CrawlerX.py https://ejemplo.com --max-pages 20

# Solo Certificate Transparency y DNS
python CrawlerX.py https://ejemplo.com --ct --dns

# Enriquecimiento completo con salida JSON
python CrawlerX.py https://ejemplo.com --shodan --ct --dns --output reporte.json

# Laboratorio: sin robots.txt, sin verificar TLS, verbose
python CrawlerX.py https://ejemplo.com --ignore-robots --insecure -v



Uso:
    python CrawlerX.py [-h] [--max-pages N] [--insecure] [--output ARCHIVO]
                       [--ignore-robots] [--ct] [--shodan] [--dns] [-v]
                       url

Descripción:
    CrawlerX: Spider pasivo para detectar versión de PHP.

Argumentos posicionales:
    url                   URL inicial, p.ej. https://ejemplo.com/

Opciones:
    -h, --help            Muestra este mensaje de ayuda y sale.
    --max-pages N         Máximo de páginas a rastrear (default: 15).
    --insecure            Desactiva la verificación TLS (solo entornos controlados).
    --output ARCHIVO, -o ARCHIVO
                          Archivo de salida: reporte.json o reporte.csv.
    --ignore-robots       Ignora robots.txt (SOLO LABORATORIOS).
    --ct                  Consultar Certificate Transparency (crt.sh) para subdominios.
    --shodan              Consultar Shodan InternetDB para la IP del dominio.
    --dns                 Resolver subdominios (requiere --ct) y dominio principal.
    -v, --verbose         Log detallado (nivel DEBUG).






