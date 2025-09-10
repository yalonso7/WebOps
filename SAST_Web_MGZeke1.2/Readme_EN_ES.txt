 MGZeke Web Security Scanners - Usage Guide (English & Español)

This guide covers two scanners included in this repository:
- `SAST_MGZeke.py` — Passive/active web scanner for OWASP Web Top 10 tests.
- `SAST_Web_MGZeke1.2.py` — Extended scanner with Sn1per-inspired reconnaissance (subdomains, ports, fingerprinting) plus OWASP checks.

Both are designed to be safe and non-destructive by default.

---

 English

 1) Requirements
- Python 3.8+
- Recommended: `pip install requests`

Optional (Windows PowerShell example to install requests):
```bash
pip install requests
```

 2) Quick Start
- Passive scan of a single site:
```bash
python SAST_MGZeke.py https://example.com
```

- Active checks (paths, methods, open redirect, injection heuristics):
```bash
python SAST_MGZeke.py https://example.com --active
```

- Scan many targets from a file (one per line) with JSON output:
```bash
python SAST_MGZeke.py targets.txt --active --format json > report.json
```

 3) SAST_MGZeke.py Usage
```bash
python SAST_MGZeke.py <target_or_file> [options]

Options:
  --format {text,json}      Output format (default: text)
  --timeout <seconds>       HTTP timeout (default: 8)
  --active                  Enable safe active tests (paths/methods/injection)
  --paths-file <file>       Extra endpoints to probe (one path per line)
  --methods <M1 M2 ...>     Methods to probe at base URL (default: GET HEAD OPTIONS TRACE)
  --max-links <N>           Max internal links to crawl (default: 15)
  --no-verify-tls           Disable TLS verification (optional)
```

Examples:
```bash
 Use custom path list
python SAST_MGZeke.py https://example.com --active --paths-file paths.txt

 Only probe OPTIONS and TRACE at base URL
python SAST_MGZeke.py https://example.com --active --methods OPTIONS TRACE

 Increase timeout
python SAST_MGZeke.py https://example.com --timeout 15
```

Findings include:
- A01 Broken Access Control (unprotected endpoints, open redirect, CSRF token heuristic)
- A02 Cryptographic Failures (HTTP use, weak TLS, missing HSTS, cookie Secure)
- A03 Injection (reflected input/XSS, SQL error leakage)
- A05 Security Misconfiguration (CSP/XFO/XCTO/Referrer/Permissions-Policy, CORS, TRACE, directory listing, exposed files)
- A10 SSRF (heuristic fetch/proxy endpoints)

 4) SAST_Web_MGZeke1.2.py Usage (with Recon)
```bash
python SAST_Web_MGZeke1.2.py <target_or_file> [options]

Options (reporting):
  --format {text,json}      Output format (default: text)
  --timeout <seconds>       Request timeout (default: 8)
  --out <dir>               Save per-target artifacts (JSON files)

Active OWASP checks (safe):
  --active                  Enable active endpoint tests
  --paths-file <file>       Extra endpoints to probe
  --methods <M1 M2 ...>     Methods to probe at base URL
  --max-links <N>           Max internal links to crawl

Recon (Sn1per-inspired):
  --subs                    Enumerate common subdomains (DNS wordlist)
  --subs-wordlist <file>    Custom subdomain wordlist
  --ports                   Scan common TCP ports
  --port-list <p1 p2 ...>   Custom port list
  --fingerprint             Collect headers/title, tech list, and hints
```

Examples:
```bash
 Passive + fingerprint only
python SAST_Web_MGZeke1.2.py https://example.com --fingerprint

 Active OWASP checks + recon + artifacts
python SAST_Web_MGZeke1.2.py example.com --active --subs --ports --fingerprint --out scans/

 Custom subdomain wordlist and port list, JSON output
python SAST_Web_MGZeke1.2.py targets.txt \
  --subs --subs-wordlist subs.txt \
  --ports --port-list 80 443 8080 8443 22 \
  --fingerprint --format json --out scans/
```

Artifacts (when `--out` is used) may include per-target JSON files:
- `findings.json`: OWASP findings for the target
- `subdomains.json`: discovered subdomains and their IPs
- `ports.json`: open ports and banners
- `fingerprint.json`: title, headers, technologies, and hints

Safety & scope notes:
- Non-destructive by default. No PUT/DELETE/PATCH or brute-force.
- Be sure you are authorized to test the specified targets.

---

 Español

 1) Requisitos
- Python 3.8+
- Recomendado: `pip install requests`

 2) Inicio Rápido
- Análisis pasivo de un sitio:
```bash
python SAST_MGZeke.py https://example.com
```

- Pruebas activas (rutas, métodos, redirecciones abiertas, heurísticas de inyección):
```bash
python SAST_MGZeke.py https://example.com --active
```

- Varios objetivos desde archivo (uno por línea) y salida JSON:
```bash
python SAST_MGZeke.py targets.txt --active --format json > reporte.json
```

 3) Uso de SAST_MGZeke.py
```bash
python SAST_MGZeke.py <objetivo_o_archivo> [opciones]

Opciones:
  --format {text,json}      Formato de salida (por defecto: text)
  --timeout <segundos>      Tiempo de espera HTTP (por defecto: 8)
  --active                  Habilitar pruebas activas seguras
  --paths-file <archivo>    Rutas adicionales a probar (una por línea)
  --methods <M1 M2 ...>     Métodos a probar en la URL base
  --max-links <N>           Máx. enlaces internos a rastrear (por defecto: 15)
  --no-verify-tls           Deshabilitar verificación TLS (opcional)
```

Ejemplos:
```bash
 Usar lista de rutas personalizada
python SAST_MGZeke.py https://example.com --active --paths-file rutas.txt

 Solo probar OPTIONS y TRACE en la base
python SAST_MGZeke.py https://example.com --active --methods OPTIONS TRACE

 Aumentar timeout
python SAST_MGZeke.py https://example.com --timeout 15
```

Categorías de hallazgos (ejemplos):
- A01 Control de Acceso Roto (endpoints no protegidos, redirección abierta, heurística CSRF)
- A02 Fallos Criptográficos (HTTP, TLS débil, HSTS ausente, cookie Secure)
- A03 Inyección (reflejo/XSS, errores SQL)
- A05 Configuración Insegura (CSP/XFO/XCTO/Referrer/Permissions-Policy, CORS, TRACE, listado directorios, archivos expuestos)
- A10 SSRF (endpoints de fetch/proxy)

 4) Uso de SAST_Web_MGZeke1.2.py (con Recon)
```bash
python SAST_Web_MGZeke1.2.py <objetivo_o_archivo> [opciones]

Opciones (reporte):
  --format {text,json}      Formato de salida (por defecto: text)
  --timeout <segundos>      Tiempo de espera (por defecto: 8)
  --out <directorio>        Guardar artefactos por objetivo (JSON)

Pruebas OWASP activas (seguras):
  --active                  Habilitar pruebas activas
  --paths-file <archivo>    Rutas adicionales a probar
  --methods <M1 M2 ...>     Métodos a probar en la base
  --max-links <N>           Máx. enlaces internos a rastrear

Recon (inspirado en Sn1per):
  --subs                    Enumerar subdominios comunes (wordlist)
  --subs-wordlist <archivo> Wordlist de subdominios personalizada
  --ports                   Escanear puertos TCP comunes
  --port-list <p1 p2 ...>   Lista de puertos personalizada
  --fingerprint             Recopilar título/encabezados, tecnologías y sugerencias
```

Ejemplos:
```bash
 Pasivo + fingerprint
python SAST_Web_MGZeke1.2.py https://example.com --fingerprint

 Pruebas OWASP activas + recon + artefactos
python SAST_Web_MGZeke1.2.py example.com --active --subs --ports --fingerprint --out escaneos/

 Wordlist de subdominios y puertos personalizados, salida JSON
python SAST_Web_MGZeke1.2.py targets.txt \
  --subs --subs-wordlist subs.txt \
  --ports --port-list 80 443 8080 8443 22 \
  --fingerprint --format json --out escaneos/
```

Artefactos (si se usa `--out`):
- `findings.json`: hallazgos OWASP del objetivo
- `subdomains.json`: subdominios descubiertos e IPs
- `ports.json`: puertos abiertos y banners
- `fingerprint.json`: título, encabezados, tecnologías y sugerencias

Notas de seguridad y alcance:
- No destructivo por defecto. Sin PUT/DELETE/PATCH ni fuerza bruta.
- Asegúrese de estar autorizado para analizar los objetivos indicados.


