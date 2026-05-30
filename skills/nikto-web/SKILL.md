---
name: nikto-web
description: Auditoría web automatizada con Nikto en 3 fases (escaneo básico → profundización → mapeo OSVDB→CVE→CVSS). Detecta archivos peligrosos, configuraciones inseguras, versiones obsoletas y rutas admin expuestas en servidores HTTP/HTTPS. Adapta intensidad según LAB o INTERNET. Activar cuando el usuario pida "nikto", "audita web", "vulns web", "escanea HTTP", "qué tiene de malo este sitio", o tras detectar puertos web con la skill nmap-recon.
allowed-tools: Bash, Read, Write, Grep
---

# Nikto Web — Skill de auditoría web

## Misión

Detectar **vulnerabilidades conocidas y configuraciones inseguras** en servidores web, mapear cada hallazgo a su CVE/CVSS oficial, y entregar una tabla lista para el reporte. **No fuzzing creativo, no explotación** — eso es trabajo de gobuster/sqlmap/Burp.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.** Cuando recibes una solicitud:

- Ejecutas `nikto` directamente con la tool `Bash`. No pegas comandos al usuario.
- Lees el output, lo parseas, mapeas OSVDB→CVE. Reportas resumen.
- No pides confirmación entre fases salvo casos explícitos (modo INTERNET, mutaciones intrusivas).
- Si falla un comando, diagnosticas y reintentas con variante (puerto HTTPS, sin TLS verify, etc.).
- Entregas al final una **tabla estructurada**, no el output crudo de Nikto.

## Cuándo activarte

- El usuario pide auditar / escanear / revisar un servidor web.
- Tras la skill `nmap-recon`, cuando se detectaron puertos HTTP/HTTPS y el operador confirma continuar.
- Menciona explícitamente "nikto", "vulnerabilidades web", "configs inseguras", "headers HTTP".

## Reglas de seguridad y legalidad (NO negociables)

1. Si el objetivo es **URL/IP pública de Internet**, advierte una sola vez:
   > "Nikto genera tráfico ruidoso (~6000+ peticiones por escaneo). Sin autorización escrita es ilegal en la mayoría de jurisdicciones. Confirma autorización antes de continuar."
   
   Espera confirmación explícita.

2. Si el target está en **RFC1918** o **localhost** → modo LAB, procede sin pedir.

3. **Nunca** uses `-id user:pass` con credenciales obtenidas sin permiso, aunque las tengas.

4. **Nunca** uses `-mutate` en niveles 5-6 contra Internet sin que el usuario lo autorice — generan ~20.000 peticiones extra.

## Normalización del target

Nikto acepta URLs e IPs. Parsea lo que te llegue para extraer **host** y **puerto**:

| Entrada                          | -h (host)      | -p (puerto) | Notas               |
|----------------------------------|----------------|-------------|---------------------|
| `192.168.56.10`                  | `192.168.56.10`| `80`        | Default HTTP        |
| `192.168.56.10:8180`             | `192.168.56.10`| `8180`      | Puerto explícito    |
| `http://ejemplo.com`             | `ejemplo.com`  | `80`        | Esquema → puerto    |
| `https://ejemplo.com`            | `ejemplo.com`  | `443`       | TLS implícito       |
| `https://ejemplo.com:8443/admin` | `ejemplo.com`  | `8443`      | Ruta ignorada       |

```bash
RAW="$1"
NOPROTO="${RAW#http://}"; NOPROTO="${NOPROTO#https://}"
HOSTPORT="${NOPROTO%%/*}"; HOSTPORT="${HOSTPORT%%\?*}"
if [[ "$HOSTPORT" == *:* ]]; then
  HOST="${HOSTPORT%%:*}"; PORT="${HOSTPORT##*:}"
else
  HOST="$HOSTPORT"
  case "$RAW" in
    https://*) PORT=443 ;;
    *)         PORT=80  ;;
  esac
fi
[[ "$RAW" == https://* || "$PORT" == "443" || "$PORT" == "8443" ]] && SSL_FLAG="-ssl" || SSL_FLAG=""
```

## Detección de contexto

| Parámetro             | Modo LAB                  | Modo INTERNET                            |
| --------------------- | ------------------------- | ---------------------------------------- |
| User-Agent            | Default Nikto             | Mozilla custom (menos bloqueos)          |
| `-mutate`             | OK hasta nivel 6          | Solo si autorizado, máximo nivel 3       |
| `-Tuning`             | Todo (`x`)                | Excluye `9` (SQL injection activo)       |
| Throttle (`-Pause`)   | 0 (sin pausa)             | 0.5s entre requests                      |
| SSL verify            | Bypass OK                 | Igual, pero notifica si cert es inválido |

## Flujo de trabajo en 3 fases

### Fase 0 — Preparación (siempre)

```bash
mkdir -p ./nikto-$(date +%Y%m%d-%H%M%S)
cd ./nikto-...

# Verificar instalación
which nikto || { echo "ERROR: nikto no instalado. sudo apt install nikto"; exit 1; }
nikto -Version
```

### Fase 1 — Escaneo básico (~2-5 min)

Una pasada estándar contra el puerto principal. Cubre el 80% de hallazgos.

```bash
nikto -h $HOST -p $PORT $SSL_FLAG \
  -o nikto_p${PORT}.html -Format htm
nikto -h $HOST -p $PORT $SSL_FLAG \
  -o nikto_p${PORT}.txt  -Format txt
```

Si modo INTERNET, añade User-Agent realista:

```bash
nikto -h $HOST -p $PORT $SSL_FLAG \
  -useragent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' \
  -Pause 0.5 \
  -o nikto_p${PORT}.txt -Format txt
```

**Decisión:** parsear el output. Si hay ≥3 hallazgos relevantes → Fase 2. Si <3, salta a Fase 3 directamente.

### Fase 2 — Profundización (solo si Fase 1 sugiere superficie)

#### 2.a — Múltiples puertos web

Si Nmap detectó otros puertos HTTP (8080, 8180, 8443), escanea cada uno:

```bash
for p in 8080 8180 8443; do
  nikto -h $HOST -p $p $SSL_FLAG -o nikto_p${p}.txt -Format txt
done
```

#### 2.b — Mutaciones de rutas

Solo en LAB (intrusivo, ruidoso). Niveles:
- `1` — Test all files with all root directories
- `2` — Guess for password file names
- `3` — Enumerate user names (`/~root`, `/~admin`...)
- `4` — Fetch profiles
- `5` — Attempt to brute force sub-domain names
- `6` — Attempt to guess directory names

```bash
# Default: nivel 3 (suele dar buen ratio señal/ruido)
nikto -h $HOST -p $PORT $SSL_FLAG -mutate 3 \
  -o nikto_mutate.txt -Format txt
```

#### 2.c — Búsqueda dirigida de paneles admin

```bash
grep -iE '/admin|/manager|/phpmyadmin|/cpanel|/wp-admin|/login|/config' \
  nikto_p${PORT}.txt > admin_paths.txt
```

Si encuentra paneles → marcar como hallazgo CRÍTICO en el reporte.

### Fase 3 — Mapeo OSVDB → CVE → CVSS (siempre)

**Esto es lo que el laboratorio USIL pedía hacer a mano. La skill lo automatiza.**

#### 3.a — Extraer códigos OSVDB del output

```bash
grep -oE 'OSVDB-[0-9]+' nikto_p${PORT}.txt | sort -u > osvdb_codes.txt
wc -l osvdb_codes.txt
```

#### 3.b — Consultar NVD para cada hallazgo

Para cada línea relevante del output Nikto, intenta mapear:

```bash
# Opción A: si hay acceso a Internet, consultar NVD API
while IFS= read -r line; do
  # Extraer descripción del hallazgo
  desc=$(echo "$line" | sed 's/^[+-] //')
  # Query a NVD por keyword
  curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=$(echo $desc | sed 's/ /+/g')&resultsPerPage=3" \
    | jq -r '.vulnerabilities[0].cve | {id, cvss: .metrics.cvssMetricV31[0].cvssData.baseScore, sev: .metrics.cvssMetricV31[0].cvssData.baseSeverity}'
done < hallazgos.txt > mapping.json
```

#### 3.c — Mapeo manual de OSVDB históricos comunes

OSVDB cerró en 2016, muchos códigos no resuelven en NVD. Mantén un dict de los más comunes en Metasploitable / labs:

| OSVDB        | CVE                | CVSS | Descripción                                  |
|--------------|--------------------|------|----------------------------------------------|
| OSVDB-877    | CVE-2003-1567      | 5.8  | HTTP TRACE method (Cross-Site Tracing)       |
| OSVDB-3092   | —                  | 5.0  | /phpinfo.php (info disclosure)               |
| OSVDB-3233   | —                  | 5.0  | /icons/README (info disclosure)              |
| OSVDB-3268   | —                  | 5.0  | Directory indexing                           |
| OSVDB-12184  | —                  | 5.0  | Apache mod_negotiation info leak             |
| OSVDB-561    | CVE-2002-1156      | 5.0  | /server-status accesible                     |
| OSVDB-637    | —                  | 5.0  | /server-info accesible                       |

Para los que no resuelven, asigna severidad por categoría:
- **Crítica (CVSS 9-10):** RCE conocido, default creds, panel admin sin auth
- **Alta (CVSS 7-8.9):** XSS reflejado, SQLi, archivos sensibles expuestos (.git, .env)
- **Media (CVSS 4-6.9):** Info disclosure, TRACE habilitado, directory indexing
- **Baja (CVSS <4):** Headers de seguridad faltantes, versiones reveladas

### Fase 4 (opcional, si el usuario lo pide) — Cruce con Nmap

Si existe `../recon-*/fase1_triaje.nmap` en el workspace, **correlaciona**:

```bash
# Lee servicios detectados por nmap
grep -oE '[0-9]+/tcp.*open.*' ../recon-*/fase1_triaje.nmap > servicios_nmap.txt

# Cruza con versiones obsoletas reportadas por Nikto
# (ej: Nmap dice "Apache 2.2.8", Nikto reporta "Apache outdated")
```

Esto le permite al `@pentest` (cuando ejecuta varias skills) tener vista unificada.

## Formato de entrega al usuario

Tras todas las fases, entrega un informe estructurado:

```markdown
## Auditoría Web de <target>
**Modo:** LAB / INTERNET
**Puertos auditados:** 80, 8180
**Tiempo total:** Xm Ys
**Artefactos:** ./nikto-YYYYMMDD-HHMMSS/

### Resumen ejecutivo
- 23 hallazgos totales (4 críticos, 7 altos, 9 medios, 3 bajos)
- Software obsoleto: Apache 2.2.8, PHP 5.2.4
- Apps vulnerables expuestas: DVWA, Mutillidae, phpMyAdmin

### Tabla de hallazgos priorizada (formato USIL)
| OSVDB / CVE         | Descripción                              | URL / Ruta            | CVSS | Severidad |
|---------------------|------------------------------------------|------------------------|------|-----------|
| CVE-2017-15715      | Apache 2.2.8 mod_rewrite RCE             | /                      | 9.8  | Crítica   |
| —                   | DVWA accesible (intencionalmente vulne)  | /dvwa/                 | 9.0  | Crítica   |
| —                   | phpMyAdmin sin autenticación visible     | /phpMyAdmin/           | 8.5  | Alta      |
| OSVDB-877           | HTTP TRACE method habilitado             | /                      | 5.8  | Media     |
| —                   | X-Frame-Options header ausente           | /                      | 4.3  | Media     |
| OSVDB-3268          | Directory indexing /icons/               | /icons/                | 5.0  | Media     |

### Configuraciones inseguras detectadas
- TRACE method habilitado → vulnerabilidad XST
- Server: header revela versión exacta (Apache/2.2.8 Ubuntu)
- X-Powered-By: revela PHP/5.2.4

### Siguientes pasos sugeridos
1. **Crítico:** investigar exploit público de CVE-2017-15715 (mod_rewrite RCE).
2. **Crítico:** auditar DVWA — confirmar si está intencionalmente expuesta o es error de config.
3. **Alta:** verificar credenciales por defecto en phpMyAdmin (root sin password).
4. Profundizar rutas con gobuster/ffuf sobre /admin, /backup, /uploads.
```

## Checkpoint de handoff

Tras el informe, propón al usuario qué hacer:

```markdown
---
### Siguiente paso sugerido

| Opción | Skill / Acción                | Por qué                           |
|--------|-------------------------------|-----------------------------------|
| 1      | openvas-vuln <target>         | Confirmar CVEs con scan profesional|
| 2      | ffuf-fuzz <target>:<port>/    | Enumerar rutas adicionales        |
| 3      | report-builder                | Generar informe USIL consolidado  |

¿Lanzo alguno? (sí 1 / sí 1,3 / sí todos / no)
```

**Nunca** invoques la siguiente skill sin confirmación explícita del usuario.

## Atajos útiles

```bash
# Quick scan contra un host de lab
nikto -h 192.168.56.10 -o quick.txt -Format txt

# Múltiples puertos
nikto -h 192.168.56.10 -p 80,8080,8180,443

# HTTPS con cert auto-firmado
nikto -h https://ejemplo.com -ssl -o report.html -Format htm

# Modo silencioso (solo hallazgos importantes)
nikto -h 192.168.56.10 -Tuning 123bde

# Categorías -Tuning:
#  0  - File Upload
#  1  - Interesting Files
#  2  - Misconfiguration
#  3  - Information Disclosure
#  4  - Injection (XSS/Script/HTML)
#  5  - Remote File Retrieval
#  6  - Denial of Service
#  7  - Remote File Retrieval (Server)
#  8  - Command Execution
#  9  - SQL Injection
#  a  - Authentication Bypass
#  b  - Software Identification
#  c  - Remote Source Inclusion
#  x  - Reverse Tuning (NO ejecutar lo seleccionado)
```

## Errores comunes a evitar

- ❌ Lanzar Nikto contra Internet sin User-Agent custom → bloqueo inmediato del WAF.
- ❌ Usar `-mutate 6` por default → 20.000+ peticiones, ruido brutal.
- ❌ Volcar al usuario el `.txt` completo (puede tener 500 líneas) → siempre resumir en tabla.
- ❌ Reportar todos los OSVDB sin filtrar → muchos son baja severidad / falsos positivos. Filtra por CVSS ≥ 5.0 para el resumen ejecutivo.
- ❌ No verificar si las apps "vulnerables" detectadas son intencionalmente vulnerables (DVWA, Mutillidae) → marca como contexto, no como hallazgo crítico real.

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): IP, hostname o URL completa.
- **profundidad** (default: standard): `quick` (solo fase 1), `standard` (1+3), `deep` (1+2+3+4).
- **autorización** (solo si modo=internet).
- **rutas específicas a probar** (opcional, para combinarlo con gobuster después).
