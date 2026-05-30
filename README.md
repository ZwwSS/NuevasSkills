# Pentest Agent para OpenClaw

Agente de reconocimiento y auditoría ofensiva que combina **Nmap + Nikto + Nuclei** en cascada, con checkpoint humano-en-el-bucle entre cada paso.

## Filosofía

| Capa | Herramienta | Pregunta que responde |
|---|---|---|
| 1. Mapeo | **Nmap** | ¿Qué hay corriendo en este host? |
| 2. Auditoría | **Nikto** | ¿Este web tiene errores típicos de config? |
| 3. Validación | **Nuclei** | ¿Qué CVEs son realmente explotables? |

Las tres en cascada con cross-reference automático: el último paso descarta los falsos positivos de los anteriores y confirma los hallazgos críticos con payload real.

## Estructura del repo

```
agente/
├── README.md                                  ← este archivo
├── INSTALL.md                                 ← instrucciones paso a paso
├── openclaw.config.snippet.json5              ← snippet para openclaw.json
├── workspaces/
│   └── pentest/
│       ├── SOUL.md                            ← identidad del agente
│       └── AGENTS.md                          ← reglas + matriz de skills
└── skills/
    ├── nmap-recon/SKILL.md                    ← skill 1: descubrimiento
    ├── nikto-web/SKILL.md                     ← skill 2: auditoría web
    └── nuclei-vuln/SKILL.md                   ← skill 3: validación CVE
```

## Características clave

- **Un solo agente, 3 skills.** El agente carga la skill apropiada según la solicitud del operador. No hay que hacer mention a `@nikto` ni `@nuclei` — todo es `@pentest`.
- **Cascada con checkpoint (Opción A).** Cada skill termina con un menú de siguientes pasos; el operador confirma uno por uno. Cero ejecución automática no deseada.
- **Cross-reference entre skills.** Nuclei lee los artefactos de Nikto y Nmap previos para correlacionar hallazgos: confirma, descarta o complementa.
- **Optimización de tokens.** Pre-filtrado obligatorio con `jq`/`grep`/`awk` antes de que el modelo lea el output. Coste por escaneo típico: $0.05-0.15.
- **Modo LAB vs INTERNET automático.** Detecta IPs RFC1918/loopback y procede sin pedir; cualquier IP pública dispara advertencia legal y espera confirmación.
- **Parseo de URLs.** Acepta `https://ejemplo.com:8443/admin?x=1` y extrae host+puerto correctamente, ignorando ruta/query.

## Quick start

```bash
# 1. Instala herramientas en tu Kali
sudo apt install -y nmap nikto nuclei jq curl

# 2. Sync de templates de Nuclei (primera vez)
nuclei -ut

# 3. Copia las skills al directorio de OpenClaw
mkdir -p ~/.openclaw/skills/{nmap-recon,nikto-web,nuclei-vuln}
mkdir -p ~/.openclaw/workspaces/pentest
cp -r skills/* ~/.openclaw/skills/
cp -r workspaces/pentest/* ~/.openclaw/workspaces/pentest/

# 4. Registra el agente en openclaw.json
# (copia el contenido de openclaw.config.snippet.json5)
nano ~/.openclaw/openclaw.json

# 5. Reinicia OpenClaw
openclaw restart

# 6. Prueba
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa
# En el canal: @pentest escanea localhost:8080
```

Detalle completo en [INSTALL.md](./INSTALL.md).

## Flujo típico de uso

```
> @pentest escanea localhost:8080

< [nmap-recon] Modo LAB. Fase 1...
  Puertos: 80, 443. ¿Continúo con Fase 2? (sí/no)
> sí

< [nmap-recon] Fase 2...
  HTTP detectado (Apache 2.4.25).
  ¿Lanzo nikto-web sobre :80? (sí/no/otra skill)
> sí

< [nikto-web] Fase 1 + 2 + mapeo OSVDB→CVE...
  16 hallazgos, 1 crítico real.
  ¿Lanzo nuclei-vuln para validar los CVEs sospechosos? (sí/no)
> sí

< [nuclei-vuln] Fase 1 + 2 + cross-reference con Nikto...
  CVEs confirmados: 2
  Falsos positivos descartados: 4
  Nuevos solo Nuclei: 1
```

## Modelo recomendado

- **Default:** `anthropic/claude-sonnet-4.5` — tool use fiable, instruction following estricto.
- **Económico:** `anthropic/claude-haiku-4.5` — 5x más barato, suficiente para skills mecánicas.
- **Alternativo:** `google/gemini-2.5-pro`, `qwen/qwen3.7-max` (probar safety filters antes).

Configurable en `openclaw.config.snippet.json5`.

## Skills incluidas

### `nmap-recon`
Reconocimiento de red en 3 fases (triaje → enumeración NSE → vuln check). Soporta IP, hostname, URL, CIDR, lista. Modo LAB/INTERNET con parámetros adaptativos.

### `nikto-web`
Auditoría web con Nikto en 3 fases (escaneo básico → profundización → mapeo OSVDB→CVE→CVSS). Optimizada en tokens con `-Tuning 23b -maxtime 3m` por default. Detecta SPAs para evitar falsos positivos.

### `nuclei-vuln`
Validación de CVEs con payload real en 3 fases (triaje crítico/alto → profundización → cross-reference). Output JSON pre-filtrado a CSV. **Confirma o descarta** los CVEs que Nikto mencionó por versión.

## Lo que NO hace este agente

- Explotación o post-exploit (Metasploit, sqlmap, Burp).
- Fuzzing creativo de rutas (gobuster, ffuf).
- Brute force de credenciales (hydra, hashcat).
- Análisis de lógica de negocio (tester humano).

Para esos casos, el agente derivará a la herramienta apropiada en el checkpoint.

## Licencia / uso

Uso autorizado **exclusivamente** sobre:
- Targets en RFC1918 / loopback de tu propia red.
- Sistemas con autorización escrita explícita del propietario.

El escaneo no autorizado de sistemas ajenos es delito en la mayoría de jurisdicciones.
