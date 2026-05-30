# Instalación del Pentest Agent en OpenClaw

## 1. Estructura final esperada en tu Kali

```
~/.openclaw/
├── openclaw.json                              ← config con el agente registrado
├── skills/
│   ├── nmap-recon/SKILL.md
│   ├── nikto-web/SKILL.md
│   └── nuclei-vuln/SKILL.md
├── workspaces/
│   └── pentest/
│       ├── SOUL.md                            ← identidad
│       └── AGENTS.md                          ← comportamiento + matriz de skills
└── agents/
    └── pentest/
        └── agent/                             ← se crea solo al primer uso
```

## 2. Instalar herramientas en el host

```bash
# Las 3 herramientas + utilidades de filtrado
sudo apt update
sudo apt install -y nmap nikto jq curl

# Nuclei: vía apt (más simple) o vía Go (más actual)
sudo apt install -y nuclei
# o si quieres la versión más reciente:
#   sudo apt install -y golang-go
#   go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
#   echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc && source ~/.bashrc

# Primera sync de templates de Nuclei (~2 min, descarga ~9000 templates)
nuclei -ut

# Verificar
nmap --version | head -1
nikto -Version
nuclei -version
jq --version
```

## 3. Permisos para Nmap (raw sockets)

Para que `nmap -sS`, `-O`, `-sU` funcionen sin sudo:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(which nmap)
```

Si no puedes elevar privilegios, el skill detecta el error y cae a `-sT` (TCP connect) automáticamente.

## 4. Copiar el agente desde este repo

Asumiendo que clonaste/descargaste esta carpeta `agente/` a tu Kali:

```bash
cd ~/ruta/donde/tienes/agente/

# Crear estructura
mkdir -p ~/.openclaw/skills/{nmap-recon,nikto-web,nuclei-vuln}
mkdir -p ~/.openclaw/workspaces/pentest

# Copiar skills
cp skills/nmap-recon/SKILL.md   ~/.openclaw/skills/nmap-recon/SKILL.md
cp skills/nikto-web/SKILL.md    ~/.openclaw/skills/nikto-web/SKILL.md
cp skills/nuclei-vuln/SKILL.md  ~/.openclaw/skills/nuclei-vuln/SKILL.md

# Copiar workspace (identidad + comportamiento del agente)
cp workspaces/pentest/SOUL.md   ~/.openclaw/workspaces/pentest/SOUL.md
cp workspaces/pentest/AGENTS.md ~/.openclaw/workspaces/pentest/AGENTS.md
```

## 5. Registrar el agente en `openclaw.json`

Edita `~/.openclaw/openclaw.json` y añade el contenido de `openclaw.config.snippet.json5` dentro de `agents.list[]`. Si es tu primer agente, copia toda la sección `agents`.

```bash
# Ver el snippet a copiar
cat openclaw.config.snippet.json5

# Editar el config
nano ~/.openclaw/openclaw.json
```

Después, reinicia el servicio:

```bash
openclaw restart
# o si lo corres en foreground:
#   Ctrl+C y volver a lanzarlo
```

## 6. Prueba rápida

### Test 1 — Target local (modo LAB, no pide autorización)

Levanta un DVWA o Juice Shop con Docker:

```bash
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa
curl -I http://localhost:8080   # debe responder HTTP 200/302
```

Y desde el canal de OpenClaw (Telegram, Slack, control-ui...):

```
@pentest escanea localhost:8080
```

**Respuesta esperada:**
1. Carga `nmap-recon`, detecta modo LAB (loopback), procede sin advertencia.
2. Ejecuta Fase 1 → tabla de puertos abiertos.
3. Pregunta si continuar con Fase 2 (NSE) o saltar a `nikto-web`.

### Test 2 — Target Internet (debe pedir autorización)

```
@pentest recon testphp.vulnweb.com
```

**Respuesta esperada:**
- Detecta modo INTERNET.
- Emite advertencia legal.
- Espera confirmación explícita antes de cualquier escaneo.

### Test 3 — Validación de cascada completa

```
@pentest escanea localhost:8080
> sí (a Fase 2 de Nmap)
> sí (a Nikto al terminar Nmap)
> sí (a Nuclei al terminar Nikto)
```

**Respuesta esperada:**
- Las 3 skills se ejecutan en orden, cada una pidiendo confirmación.
- La skill `nuclei-vuln` lee los artefactos de Nikto/Nmap previos y hace cross-reference.
- Reporte final con 3 categorías: confirmados, descartados, únicos.

## 7. Troubleshooting

| Síntoma | Causa probable / fix |
|---|---|
| `"skill X not found"` | Verifica que `~/.openclaw/skills/X/SKILL.md` existe y que `skills: ["X"]` está en el agente. |
| Agente no responde al mention | El `id` del agente en `openclaw.json` debe coincidir exactamente con el mention. |
| Todos los puertos `filtered` | Firewall del host o de OpenClaw. Prueba `-Pn` y revisa `iptables -L`. |
| Nmap muy lento contra Internet | Normal con `-T3`. Si necesitas más rápido y tienes autorización: `-T4 --min-rate 500`. |
| Nikto tarda 25 min | Falta el `-Tuning 23b -maxtime 3m` del SKILL.md optimizado. Verifica que copiaste la versión correcta. |
| Nuclei: `no templates loaded` | Falta sync inicial. Corre `nuclei -ut`. |
| Nuclei tarda mucho contra Internet | Aplica `-rate-limit 50` (default en modo INTERNET de la skill). |
| Target cae a mitad de Nikto/Nuclei | Target frágil (dev server). La skill aplica `-Pause` automáticamente, pero puedes forzarlo: di "modo lento" al agente. |
| Output del chat saturado de líneas | El agente no está pre-filtrando. Revisa que cada SKILL.md tenga la sección "Pre-filtrado obligatorio". |
| Coste de tokens alto | Verifica que `jq`/`grep` están instalados y que el agente los usa antes de `Read`. |

## 8. Actualización periódica

```bash
# Templates de Nuclei (recomendado semanal)
nuclei -ut

# Base de datos de Nikto (mensual)
nikto -update

# Nmap scripts (con apt update + upgrade)
sudo apt update && sudo apt upgrade -y nmap
```

## 9. Estructura de artefactos generados

Cada sesión crea workspace timestamped en el directorio actual del agente:

```
./recon-20260530-013015/                ← nmap-recon
├── fase1_triaje.{nmap,xml,gnmap}
├── nse_{ftp,ssh,smb,http,mysql}.txt
└── nse_vuln.txt

./nikto-20260530-013232/                ← nikto-web
├── nikto_p80.txt
├── nikto_p80.filtered.txt              ← pre-filtrado para el agente
└── nikto_p80.html

./nuclei-20260530-013500/               ← nuclei-vuln
├── results_fase1.jsonl                 ← output crudo
├── hallazgos_fase1.csv                 ← pre-filtrado para el agente
├── hallazgos_total.csv
├── cves_confirmados.txt
├── cves_falsos_pos.txt
└── cves_solo_nuclei.txt
```

Los artefactos `.filtered.*` y `.csv` son los que el agente lee. Los crudos quedan en disco para auditoría humana.
