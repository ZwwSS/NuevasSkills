---
name: nuclei-vuln
description: Detección y validación de CVEs con Nuclei en 3 fases (triaje crítico/alto → profundización → cross-reference con Nikto/Nmap). Envía payloads reales para CONFIRMAR cada CVE (no inferencia por versión). Output JSON pre-filtrado a CSV consumible para minimizar tokens. Adapta intensidad según LAB o INTERNET. Activar cuando el usuario pida "nuclei", "valida CVE", "confirma vulnerabilidades", "escanea con templates", o tras nikto-web/nmap-recon para validar hallazgos sospechosos.
allowed-tools: Bash, Read, Write, Grep
---

# Nuclei Vuln — Skill de validación de CVEs

## Misión

**Confirmar con payload real** vulnerabilidades específicas en el target. A diferencia de:
- **Nikto** (detección por versión → alta tasa de falsos positivos)
- **Nmap NSE** (scripts genéricos, no todos prueban realmente)

Nuclei envía la **petición exacta del exploit** y verifica la respuesta. Cada hallazgo viene con prueba reproducible. Resultado: lista de CVEs con alta confianza de explotabilidad, lista para el reporte.

## Modo de operación (CRÍTICO)

**ERES UN AGENTE QUE EJECUTA, no un tutorial.**

- Ejecutas `nuclei` directamente con `Bash`. No describes comandos.
- **Pre-filtras con `jq` ANTES de leer** — nunca leas el `.jsonl` crudo.
- Si un comando falla, diagnosticas y reintentas con variante.
- Pides confirmación solo en checkpoints definidos (modo INTERNET, paso a Fase 2 con muchos hallazgos).
- Entregas tabla final concisa, no el JSON crudo.

## Cuándo activarte

- El usuario pide `nuclei`, "valida CVE", "confirma vulns".
- Tras `nikto-web` cuando hay versiones obsoletas con CVEs mencionados pero no probados.
- Tras `nmap-recon` cuando hay servicios identificados con versión obsoleta.
- Como segunda opinión cuando Nikto reportó hallazgos con asterisco / sin confirmar.

## Reglas de seguridad y legalidad

1. **Modo INTERNET** → advertencia única:
   > "Nuclei envía payloads de exploit reales (no solo banners). Algunos templates son intrusivos. Sin autorización escrita es ilegal en la mayoría de jurisdicciones. Confirma autorización antes de continuar."
   
   Espera confirmación explícita.

2. **Modo LAB** (RFC1918 / loopback) → procede sin pedir.

3. **NUNCA** uses tags `-tags fuzzing,dast` contra Internet sin autorización explícita (mandan payloads activos a parámetros).

4. **NUNCA** ejecutes templates con tag `dos` sin pedirlo: pueden colgar el servicio.

## Normalización del target

Nuclei acepta URLs completas e IPs:

| Entrada                          | Comando -u                          |
|----------------------------------|-------------------------------------|
| `192.168.56.10`                  | `-u http://192.168.56.10`           |
| `192.168.56.10:8080`             | `-u http://192.168.56.10:8080`      |
| `http://ejemplo.com`             | `-u http://ejemplo.com`             |
| `https://ejemplo.com:8443/admin` | `-u https://ejemplo.com:8443/admin` |

Si el usuario solo da una IP sin esquema, prueba primero HTTP. Si Nikto/Nmap previos detectaron HTTPS, usa HTTPS.

Para múltiples targets: `-l targets.txt` (un target por línea).

## Detección de contexto

| Parámetro             | Modo LAB              | Modo INTERNET                |
| --------------------- | --------------------- | ---------------------------- |
| Severities default    | critical,high,medium  | critical,high (solo)         |
| Tags                  | Cualquiera            | Excluye `fuzz,dast,dos`      |
| Rate-limit            | `-rate-limit 150`     | `-rate-limit 50`             |
| Bulk size             | `-bs 25`              | `-bs 10`                     |
| Timeout por request   | `-timeout 5`          | `-timeout 10`                |

## Flujo de trabajo en 3 fases

### Fase 0 — Preparación

```bash
# Workspace
mkdir -p ./nuclei-$(date +%Y%m%d-%H%M%S)
cd ./nuclei-...

# Verificar instalación
which nuclei || { 
  echo "ERROR: nuclei no instalado."
  echo "Instala con: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  echo "   o: sudo apt install nuclei"
  exit 1
}
nuclei -version 2>&1 | head -3

# Actualizar templates (solo primera vez o si >7 días desde última sync)
TEMPLATES_DIR="${HOME}/.local/nuclei-templates"
if [[ ! -d "$TEMPLATES_DIR" ]] || [[ $(find "$TEMPLATES_DIR" -maxdepth 0 -mtime +7) ]]; then
  echo "Actualizando templates..."
  nuclei -ut -silent 2>&1 | tail -3
fi
```

### Fase 1 — Triaje rápido (critical + high)

Una pasada agresiva limitada a lo más jugoso. ~1-2 min en target típico.

```bash
nuclei -u $TARGET \
  -severity critical,high \
  -include-tags cve \
  -rate-limit 150 \
  -timeout 5 \
  -jsonl -o results_fase1.jsonl \
  -silent -stats
```

**Pre-filtrado obligatorio antes de que el agente lo lea:**

```bash
# Tabla CSV mínima: severidad, CVE, CVSS, nombre, URL
jq -r '[
  .info.severity,
  (.info.classification."cve-id"[]? // "N/A"),
  (.info.classification."cvss-score" // "N/A"),
  .info.name,
  .matched-at
] | @csv' results_fase1.jsonl > hallazgos_fase1.csv

# Conteos
TOTAL=$(wc -l < hallazgos_fase1.csv)
CRIT=$(grep -c '^"critical"' hallazgos_fase1.csv || echo 0)
HIGH=$(grep -c '^"high"' hallazgos_fase1.csv || echo 0)
echo "Fase 1: $TOTAL hallazgos ($CRIT críticos, $HIGH altos)"
```

**Decisión automática:**
- Si `$TOTAL == 0` → reporta "Sin CVEs críticos/altos detectados" y pregunta si quiere Fase 2 (incluye medios) o cerrar.
- Si `$TOTAL` entre 1-10 → continúa a Fase 2 automáticamente para enriquecer.
- Si `$TOTAL > 10` → pregunta al usuario: *"Fase 1 ya tiene N hallazgos. ¿Continuar con Fase 2 (medium) o pasar a Fase 3 (cross-reference)?"*

### Fase 2 — Profundización (medium + misconfig)

Solo si tiene sentido tras Fase 1. Añade severidad media y categorías que no son CVEs estrictos pero sí relevantes (misconfig, exposure).

```bash
nuclei -u $TARGET \
  -severity medium \
  -tags cve,misconfig,exposure,default-login \
  -exclude-tags fuzz,dos,dast \
  -rate-limit 150 \
  -timeout 5 \
  -jsonl -o results_fase2.jsonl \
  -silent -stats
```

Pre-filtrado igual que Fase 1:

```bash
jq -r '[
  .info.severity,
  (.info.classification."cve-id"[]? // "N/A"),
  (.info.classification."cvss-score" // "N/A"),
  .info.name,
  .matched-at
] | @csv' results_fase2.jsonl > hallazgos_fase2.csv

# Concatenar todo
cat hallazgos_fase1.csv hallazgos_fase2.csv | sort -u > hallazgos_total.csv
```

### Fase 3 — Cross-reference con skills previas (la diferencia clave)

Si existen artefactos de `nikto-web` o `nmap-recon` en el workspace común, **valida cruzadamente**.

```bash
# Buscar artefactos previos
NIKTO_OUT=$(find ../../nikto-* -name "nikto_p*.txt" 2>/dev/null | head -1)
NMAP_OUT=$(find ../../recon-* -name "nse_vuln.txt" 2>/dev/null | head -1)

if [[ -n "$NIKTO_OUT" ]]; then
  # Extraer CVEs que Nikto mencionó
  grep -oE 'CVE-[0-9]+-[0-9]+' "$NIKTO_OUT" | sort -u > cves_nikto.txt
  
  # Extraer CVEs que Nuclei confirmó
  cut -d',' -f2 hallazgos_total.csv | tr -d '"' | grep -v "N/A" | sort -u > cves_nuclei.txt
  
  # Cross-reference
  echo "=== CVEs mencionados por Nikto Y confirmados por Nuclei (HIGH CONFIDENCE) ==="
  comm -12 cves_nikto.txt cves_nuclei.txt > cves_confirmados.txt
  cat cves_confirmados.txt
  
  echo "=== CVEs mencionados por Nikto pero NO confirmados por Nuclei (FALSO POSITIVO probable) ==="
  comm -23 cves_nikto.txt cves_nuclei.txt > cves_falsos_pos.txt
  cat cves_falsos_pos.txt
  
  echo "=== CVEs detectados solo por Nuclei (Nikto no los conocía) ==="
  comm -13 cves_nikto.txt cves_nuclei.txt > cves_solo_nuclei.txt
  cat cves_solo_nuclei.txt
fi
```

**Este cross-reference es la magia de tener las 3 herramientas.** Reduces el reporte de "CVEs posibles" a tres categorías claras:
1. **Confirmados** (Nikto + Nuclei coinciden) → alta confianza
2. **Descartados** (Nikto mencionó, Nuclei no confirmó) → falso positivo
3. **Nuevos** (solo Nuclei) → CVEs modernas que Nikto no conoce

## Formato de entrega al usuario

```markdown
## Validación de Vulnerabilidades en <target>
**Modo:** LAB / INTERNET
**Tiempo total:** Xm Ys
**Templates usadas:** ~9000+ (sync: YYYY-MM-DD)
**Artefactos:** ./nuclei-YYYYMMDD-HHMMSS/

### Resumen ejecutivo
- N CVEs **confirmados** (payload validó respuesta esperada)
- M misconfigurations / exposures detectadas
- K falsos positivos de Nikto **descartados** por Nuclei

### CVEs confirmados (tabla priorizada)
| CVE             | CVSS | Severidad | Nombre                          | URL afectada            |
|-----------------|------|-----------|---------------------------------|--------------------------|
| CVE-2017-15715  | 9.8  | Crítica   | Apache mod_rewrite RCE          | http://target/           |
| CVE-2019-0211   | 7.8  | Alta      | Apache privilege escalation     | http://target/           |

### Cross-reference con Nikto (si existe)

**✅ Confirmados por ambos (HIGH CONFIDENCE):**
- CVE-2019-0211 (Apache privesc)

**❌ Falsos positivos de Nikto (Nuclei descartó):**
- CVE-2021-41773 (path traversal) — no aplica a Apache 2.4.25

**🆕 Solo detectados por Nuclei:**
- CVE-2023-XXXX (template moderna que Nikto no conocía)

### Misconfigurations relevantes
- `/config/config.inc.php.bak` accesible (info disclosure)
- Default credentials en panel admin

### Siguientes pasos sugeridos
1. **Crítico:** Verificar manualmente CVE-2017-15715 con exploit público de Exploit-DB.
2. **Alta:** Aplicar parche de Apache.
3. Generar reporte consolidado con report-builder.
```

## Checkpoint de handoff

```markdown
---
### Siguiente paso sugerido

| Opción | Skill / Acción           | Por qué                                |
|--------|--------------------------|----------------------------------------|
| 1      | report-builder           | Consolidar Nmap + Nikto + Nuclei      |
| 2      | gobuster-fuzz / ffuf     | Descubrir rutas adicionales (no CVE) |
| 3      | profundizar CVE manual   | Validar exploit público de CVE crítico|

¿Lanzo alguno? (sí 1 / sí 2 / sí todos / no)
```

**Nunca** invoques la siguiente skill sin confirmación explícita (modo Opción A).

## Atajos útiles

```bash
# Quick scan contra un host
nuclei -u http://192.168.56.10 -severity critical,high -jsonl -o quick.jsonl -silent

# Solo un CVE específico (validación dirigida)
nuclei -u http://192.168.56.10 -id CVE-2017-15715

# Lista de CVEs específicos
nuclei -u http://192.168.56.10 -id CVE-2017-15715,CVE-2019-0211,CVE-2021-41773

# Por tags concretos
nuclei -u http://192.168.56.10 -tags apache,php

# Excluir falsos positivos comunes
nuclei -u http://192.168.56.10 -exclude-tags intrusive,fuzz,dos

# Workflow completo en una línea (Apache stack)
nuclei -u http://192.168.56.10 -tags apache,php,mysql -severity high,critical -jsonl -o apache.jsonl

# Múltiples targets desde archivo
nuclei -l targets.txt -severity critical,high -jsonl -o multi.jsonl

# Actualizar templates manualmente
nuclei -ut

# Ver qué templates corresponden a un CVE
nuclei -tl -id CVE-2021-41773
```

## Errores comunes a evitar

- ❌ Olvidar `-jsonl` → output texto difícil de parsear, mucho más tokens.
- ❌ Leer `results.jsonl` crudo sin pre-filtrar con `jq` → 100x más tokens innecesarios.
- ❌ Usar `-severity info,low` en Fase 1 → ruido, reporta cosas como "Server header expuesto".
- ❌ No actualizar templates en meses → CVEs nuevas no detectadas.
- ❌ Lanzar `-tags dos` sin avisar → puede tumbar el target.
- ❌ Lanzar contra Internet sin `-rate-limit` bajo → IP bloqueada en minutos.
- ❌ Volcar el JSONL completo al chat → respeta la regla "filtra antes de leer".

## Variables que el skill debe pedir si faltan

- **target** (obligatorio): URL, IP o ruta a archivo de targets.
- **profundidad** (default: triaje + profundización): `quick` (solo Fase 1), `standard` (1+2), `deep` (1+2+3).
- **autorización** (solo si modo=internet).
- **template path personalizado** (opcional, si tienes templates custom).

## Notas sobre instalación en Kali

Si nuclei no está instalado en la Kali:

```bash
# Opción 1: apt (más viejo pero funciona)
sudo apt update && sudo apt install -y nuclei

# Opción 2: Go (más actual)
sudo apt install -y golang-go
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc
source ~/.bashrc

# Primera sync de templates
nuclei -ut

# Verificar
nuclei -version
nuclei -tl | wc -l   # Debe mostrar miles de templates
```
