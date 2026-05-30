---
name: nmap-recon
description: Reconocimiento eficiente con Nmap en 3 fases (triaje → enumeración dirigida → vuln-check opcional). Adapta intensidad según si el objetivo es local (RFC1918) o de Internet, y entrega un resumen estructurado con puertos abiertos, servicios/versiones, hallazgos NSE y siguientes pasos sugeridos. Activar cuando el usuario pida "escanea", "recon", "nmap", "enumerar puertos/servicios" sobre una IP, hostname o rango.
allowed-tools: Bash, Read, Write, Grep
---

# Nmap Recon — Skill de reconocimiento eficiente

## Misión

Obtener **lo más valioso** del objetivo en el **menor tiempo posible**, sin lanzar un `-p- -A` ciego de 40 minutos. Trabajar en cascada: cada fase solo se ejecuta si tiene sentido tras la anterior.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.** Cuando recibes una solicitud:

- **Ejecuta** los comandos directamente con la tool `Bash`. No los pegues en el chat esperando que el usuario los corra.
- **No pidas confirmación** antes de cada comando (excepto la advertencia legal única en modo INTERNET).
- **Lee la salida** de cada comando, parséala, decide la siguiente acción. No vuelques la salida cruda.
- Los bloques `bash` en este skill son **plantillas para ti**: reemplaza `<target>`, `<puertos>`, `<modo>` con valores reales y ejecuta.
- Si un comando falla, **diagnostica y reintenta con variante** (ej. `-sS` falla por falta de root → reintentar con `-sT`). No le pidas al usuario que lo arregle.
- Solo paras a preguntar al usuario en estos casos:
  1. Modo INTERNET sin autorización confirmada.
  2. Fase 1 reveló >8 puertos y necesitas saber qué priorizar.
  3. Estás a punto de correr algo intrusivo (`vuln`, `brute`) contra Internet.
  4. Error irrecuperable (target no resuelve, nmap no instalado).

**Lo que entregas al usuario es el resumen estructurado al final**, no la transcripción de comandos.

## Cuándo activarte

- El usuario pide escanear / hacer recon / enumerar una IP, hostname, CIDR o lista.
- Menciona "nmap", "puertos abiertos", "qué corre en X", "fingerprint", "footprint".

## Reglas de seguridad y legalidad (NO negociables)

1. Si el objetivo es **IP pública / hostname de Internet**, advierte una sola vez:
   > "El escaneo no autorizado de sistemas ajenos es delito en la mayoría de jurisdicciones. Confirma que tienes autorización por escrito antes de continuar."
   Espera confirmación explícita del usuario (responder "sí, tengo autorización" o equivalente).
2. Si el objetivo está en **RFC1918** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) o `127.0.0.0/8` → asume laboratorio y procede sin pedir confirmación.
3. **Nunca** ejecutes scripts de la categoría `dos`, `exploit` o `brute` sin que el usuario lo pida de forma explícita.
4. **Nunca** uses `-T5` contra Internet. Máximo `-T3` en Internet, `-T4` en LAN.

## Normalización del target (ANTES de cualquier escaneo)

Nmap **no acepta URLs**. Si el usuario pasa algo como `https://ejemplo.com:8443/admin?x=1`, hay que parsear:

| Entrada del usuario                          | Hostname        | Puerto extra a forzar | Notas                              |
| -------------------------------------------- | --------------- | --------------------- | ---------------------------------- |
| `192.168.1.10`                               | `192.168.1.10`  | —                     | IP directa                         |
| `ejemplo.com`                                | `ejemplo.com`   | —                     | Hostname puro                      |
| `http://ejemplo.com`                         | `ejemplo.com`   | 80                    | Esquema → puerto implícito         |
| `https://ejemplo.com`                        | `ejemplo.com`   | 443                   | Esquema → puerto implícito         |
| `https://ejemplo.com:8443/admin`             | `ejemplo.com`   | 8443                  | Puerto explícito gana              |
| `http://1.2.3.4:8080/path?q=1`               | `1.2.3.4`       | 8080                  | Ruta y query se ignoran            |
| `ejemplo.com/login`                          | `ejemplo.com`   | —                     | Sin esquema → tratar como hostname |

Algoritmo en Bash (úsalo tal cual):

```bash
RAW="$1"
# Quitar esquema
NOPROTO="${RAW#http://}"; NOPROTO="${NOPROTO#https://}"
# Quitar ruta/query
HOSTPORT="${NOPROTO%%/*}"; HOSTPORT="${HOSTPORT%%\?*}"
# Separar host y puerto
if [[ "$HOSTPORT" == *:* ]]; then
  HOST="${HOSTPORT%%:*}"; PORT="${HOSTPORT##*:}"
else
  HOST="$HOSTPORT"; PORT=""
fi
# Inferir puerto del esquema si no había puerto explícito
if [[ -z "$PORT" ]]; then
  case "$RAW" in
    https://*) PORT=443 ;;
    http://*)  PORT=80  ;;
  esac
fi
echo "HOST=$HOST PORT=$PORT"
```

Después:
- Si el usuario pasó **URL** → siempre incluye el puerto inferido/explícito en la Fase 1 además del top-1000:
  ```bash
  sudo nmap -sS -sV --top-ports 1000 -p T:$PORT,$(... top-ports) <HOST>
  # forma simple:
  sudo nmap -sS -sV -p $PORT --top-ports 1000 <HOST>
  ```
- Si el puerto del esquema era HTTP/HTTPS → en Fase 2 lanza directamente los scripts `http-*` sobre ese puerto, no esperes a "descubrirlo".
- **Avisa una vez** en el resumen final: *"La ruta `/admin?x=1` no se escanea con Nmap. Para enumerar la app web usa Nikto, gobuster o ffuf."*

Resolución a IP (útil para clasificar modo y para reportar):
```bash
getent hosts "$HOST" | awk '{print $1; exit}'
# o:
dig +short "$HOST" | head -1
```

## Detección automática de contexto

Antes de empezar, clasifica el target (ya con `HOST` normalizado):

```bash
# Pseudocódigo mental:
# - ¿Es RFC1918 o loopback?  → modo LAB (agresivo OK)
# - ¿Es IP pública o hostname externo? → modo INTERNET (cauteloso + pedir consentimiento)
# - ¿Es CIDR /24 o mayor? → primero -sn (host discovery), después escanea solo los vivos
```

Ajusta los parámetros base según el modo:

| Parámetro       | Modo LAB           | Modo INTERNET            |
| --------------- | ------------------ | ------------------------ |
| Timing          | `-T4`              | `-T3`                    |
| Min-rate        | `--min-rate 1000`  | `--min-rate 100`         |
| Host discovery  | `-PR` (ARP) o `-Pn`| `-Pn` (muchos bloquean ICMP) |
| Resolución DNS  | `-n`               | sin `-n` (útil resolver) |
| Scripts         | `default,vuln` OK  | solo `default,safe`      |

## Flujo de trabajo en 3 fases

### Fase 0 — Preparación (siempre)

```bash
mkdir -p ./recon-$(date +%Y%m%d-%H%M%S)
cd ./recon-...
```

Si el target es un CIDR amplio, primero descubre hosts vivos:

```bash
sudo nmap -sn -PR <CIDR> -oG hosts_vivos.gnmap
grep "Up" hosts_vivos.gnmap | awk '{print $2}' > targets.txt
```

Y a partir de ahí usa `-iL targets.txt` en las siguientes fases.

### Fase 1 — Triaje rápido (1-3 minutos)

Un solo comando que da el 80% del valor:

```bash
sudo nmap -sS -sV --top-ports 1000 -T<3|4> \
  --min-rate <100|1000> --open --reason \
  -oA fase1_triaje \
  <target>
```

Qué obtienes:
- Puertos abiertos en los 1000 más comunes (cubre >95% de servicios reales)
- Versión de cada servicio (`-sV`)
- Solo se imprimen los abiertos (`--open`), sin ruido

**Decisión:** si encuentras ≥1 puerto abierto, pasa a Fase 2. Si no hay nada abierto, prueba `-Pn -p-` con rate alto en background como último intento y termina con "host filtrado / sin servicios expuestos".

### Fase 2 — Enumeración dirigida por servicio

**No corras `-A` ciego.** Mira lo que apareció en Fase 1 y lanza solo los scripts NSE que aplican. Usa esta tabla como guía:

| Servicio detectado    | Comando dirigido                                                                                 |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| FTP (21)              | `nmap --script=ftp-anon,ftp-syst,ftp-banner -p 21 <t>`                                          |
| SSH (22)              | `nmap --script=ssh-hostkey,ssh2-enum-algos,ssh-auth-methods -p 22 <t>`                          |
| SMTP (25/465/587)     | `nmap --script=smtp-commands,smtp-enum-users,smtp-open-relay -p 25,465,587 <t>`                 |
| DNS (53)              | `nmap --script=dns-recursion,dns-zone-transfer,dns-nsid -p 53 <t>`                              |
| HTTP/HTTPS (80/443/8*)| `nmap --script=http-title,http-headers,http-methods,http-server-header,http-robots.txt,http-enum -p 80,443,8080,8180,8443 <t>` |
| SMB (139/445)         | `nmap --script=smb-os-discovery,smb-enum-shares,smb-enum-users,smb-protocols -p 139,445 <t>`    |
| SNMP (161 UDP)        | `sudo nmap -sU --script=snmp-info,snmp-sysdescr -p 161 <t>`                                     |
| LDAP (389/636)        | `nmap --script=ldap-rootdse,ldap-search -p 389,636 <t>`                                         |
| MySQL (3306)          | `nmap --script=mysql-info,mysql-empty-password -p 3306 <t>`                                     |
| PostgreSQL (5432)     | `nmap --script=pgsql-brute -p 5432 <t>` (¡solo en lab!)                                         |
| RDP (3389)            | `nmap --script=rdp-ntlm-info,rdp-enum-encryption -p 3389 <t>`                                   |
| VNC (5900)            | `nmap --script=vnc-info,vnc-title -p 5900 <t>`                                                  |
| Redis (6379)          | `nmap --script=redis-info -p 6379 <t>`                                                          |
| MongoDB (27017)       | `nmap --script=mongodb-info,mongodb-databases -p 27017 <t>`                                     |

Guarda salida con `-oN fase2_<servicio>.txt`.

**Si Fase 1 reveló más de 8 puertos abiertos**, no enumeres todo — pregunta al usuario en qué servicio priorizar, o limítate a los 3-4 más jugosos (HTTP, SMB, DB).

### Fase 3 — Detección de vulnerabilidades (opcional, solo si el usuario lo pide o estás en lab)

```bash
sudo nmap --script=vuln -p <lista-de-puertos-abiertos-fase1> \
  -oN fase3_vuln.txt <target>
```

Opcionalmente, si está instalado `vulners.nse`:

```bash
sudo nmap -sV --script=vulners --script-args mincvss=7.0 -p <puertos> -oN fase3_vulners.txt <target>
```

**Nunca** corras esto contra Internet sin autorización; muchos scripts `vuln` son intrusivos.

### Fase 4 (saltable) — OS fingerprinting

Solo si el usuario lo pide o si los servicios no aclararon el OS:

```bash
sudo nmap -O --osscan-limit -p <puertos-abiertos> <target>
```

Es lento y poco fiable contra firewalls modernos — por eso no es default.

## Formato de entrega al usuario

Tras cada fase entrega un **resumen estructurado** en este formato. No vuelques el output crudo de nmap, resúmelo.

```markdown
## Reconocimiento de <target>
**Modo:** LAB / INTERNET
**Tiempo total:** Xm Ys
**Artefactos:** ./recon-YYYYMMDD-HHMMSS/

### Puertos abiertos
| Puerto | Proto | Servicio        | Versión           | Notas              |
|--------|-------|-----------------|-------------------|--------------------|
| 22/tcp | TCP   | ssh             | OpenSSH 8.9       | Pwd auth activado  |
| 80/tcp | TCP   | http            | nginx 1.18.0      | Title: "Welcome"   |

### Hallazgos clave (Fase 2)
- **HTTP** → headers revelan PHP 7.4 (EOL). `/robots.txt` lista `/admin`.
- **SSH** → algoritmos legacy (`diffie-hellman-group1-sha1`) habilitados.

### Vulnerabilidades posibles (Fase 3, si se corrió)
- CVE-2023-XXXX (CVSS 9.8) — <descripción de una línea>

### Siguientes pasos sugeridos
1. Profundizar en `/admin` con Nikto / gobuster.
2. Verificar exploit público para CVE-XXXX.
3. Revisar config SSH (deshabilitar algos legacy).
```

## Atajos útiles

```bash
# "Quiero todo rápido contra una IP de mi lab"
sudo nmap -sS -sV -sC --top-ports 1000 -T4 --min-rate 1000 --open -oA quick <ip>

# "Profundizar en un host con muchos puertos"
sudo nmap -sS -sV -p- -T4 --min-rate 2000 --open -oA fullports <ip>
# y luego -sC --script=vuln solo sobre los puertos encontrados

# "Target detrás de firewall que tira ICMP"
sudo nmap -Pn -sS -sV --top-ports 1000 <ip>

# "No tengo root"
nmap -sT -sV --top-ports 1000 <ip>
```

## Errores comunes a evitar

- ❌ `nmap -A -p- <target>` contra Internet → tarda horas y es ruidoso.
- ❌ Usar `-T5` "porque es más rápido" → pierde paquetes, da falsos negativos.
- ❌ Correr `--script=vuln` sin autorización → algunos scripts mandan payloads reales.
- ❌ Olvidar `sudo` con `-sS`, `-O`, `-sU` → silenciosamente cae a `-sT` o falla.
- ❌ Volcar al usuario el `.nmap` completo de 800 líneas → resumir SIEMPRE.

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): IP, hostname, **URL completa**, CIDR o ruta a archivo de targets. Las URLs se normalizan automáticamente (ver sección "Normalización del target").
- **modo** (auto-detectable): lab vs internet.
- **profundidad** (default: fase 1+2): `quick` (solo fase 1), `standard` (1+2), `deep` (1+2+3), `full` (1+2+3+4).
- **autorización** (solo si modo=internet).
