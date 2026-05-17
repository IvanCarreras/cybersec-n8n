#!/usr/bin/env python3
"""
CyberSec Daily Scraper
Fuentes: NVD NIST API, CISA KEV, BleepingComputer RSS, The Hacker News RSS
Output: JSON estructurado para n8n → Telegram

Uso:
  python3 cybersec_scraper.py           → ejecuta el scraper completo
  python3 cybersec_scraper.py --check   → verifica dependencias (usado por Docker setup)
"""

import json
import sys
import re
import logging
from datetime import datetime, timezone, timedelta

import requests
import feedparser

# ── Check mode (usado por scraper-setup en Docker) ─────────────────────────────
if "--check" in sys.argv:
    print("✅ requests y feedparser disponibles.")
    sys.exit(0)

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
log = logging.getLogger(__name__)

# ── Configuración ──────────────────────────────────────────────────────────────
CVSS_MIN       = 7.0   # Solo CVEs con CVSS >= este valor
MAX_CVES       = 5     # Máximo CVEs de NVD
MAX_CISA       = 3     # Máximo entradas CISA KEV
MAX_NEWS       = 4     # Máximo noticias RSS (total entre ambas fuentes)
LOOKBACK_HOURS = 48    # Ventana de tiempo hacia atrás

HEADERS = {"User-Agent": "CyberSecScraper/1.0 (daily-briefing-bot)"}
TIMEOUT = 15

# ── Helpers ────────────────────────────────────────────────────────────────────

def get(url, params=None):
    try:
        r = requests.get(url, headers=HEADERS, params=params, timeout=TIMEOUT)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        log.warning(f"GET {url} falló: {e}")
        return None


def cvss_to_criticidad(score):
    if score is None:
        return "MEDIA"
    score = float(score)
    if score >= 9.0:
        return "CRÍTICA"
    if score >= 7.0:
        return "ALTA"
    if score >= 4.0:
        return "MEDIA"
    return "BAJA"


def since_iso():
    dt = datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def escape_md(text):
    """Escapa caracteres especiales para Telegram MarkdownV2."""
    if not text:
        return ""
    chars = r"_*[]()~`>#+-=|{}.!"
    return re.sub(f"([{re.escape(chars)}])", r"\\\1", str(text))


# ── Fuente 1: NVD NIST API ─────────────────────────────────────────────────────

def fetch_nvd():
    log.info("Consultando NVD NIST API...")
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {
        "pubStartDate":   since_iso(),
        "pubEndDate":     datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "cvssV3Severity": "HIGH",
        "resultsPerPage": 20,
    }
    data = get(url, params)
    if not data:
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve    = item.get("cve", {})
        cve_id = cve.get("id", "N/A")

        desc = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "Sin descripción disponible."
        )

        score = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                score = entries[0].get("cvssData", {}).get("baseScore")
                break

        if score and float(score) < CVSS_MIN:
            continue

        configs  = cve.get("configurations", [])
        affected = []
        for cfg in configs[:2]:
            for node in cfg.get("nodes", [])[:2]:
                for match in node.get("cpeMatch", [])[:2]:
                    cpe   = match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) > 4:
                        affected.append(f"{parts[3]} {parts[4]}")

        affected_str = ", ".join(set(affected)) if affected else "Ver NVD para detalles"
        refs         = cve.get("references", [])
        url_ref      = refs[0]["url"] if refs else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        titulo       = f"{cve_id} — {desc[:80]}{'...' if len(desc) > 80 else ''}"

        results.append({
            "titulo":             titulo,
            "tipo":               "CVE",
            "criticidad":         cvss_to_criticidad(score),
            "resumen":            desc[:300],
            "cve_id":             cve_id,
            "cvss":               str(score) if score else None,
            "sistemas_afectados": affected_str,
            "url":                url_ref,
            "recomendacion":      "Revisar y aplicar parches según el advisory del fabricante.",
        })

        if len(results) >= MAX_CVES:
            break

    log.info(f"NVD: {len(results)} CVEs encontrados")
    return results


# ── Fuente 2: CISA KEV ─────────────────────────────────────────────────────────

def fetch_cisa_kev():
    log.info("Consultando CISA KEV...")
    url  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = get(url)
    if not data:
        return []

    cutoff  = datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)
    results = []

    for vuln in reversed(data.get("vulnerabilities", [])):
        try:
            added = datetime.strptime(vuln.get("dateAdded", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            continue

        if added < cutoff:
            continue

        cve_id  = vuln.get("cveID", "N/A")
        product = vuln.get("product", "")
        vendor  = vuln.get("vendorProject", "")
        name    = vuln.get("vulnerabilityName", "")
        desc    = vuln.get("shortDescription", "Sin descripción.")
        action  = vuln.get("requiredAction", "Aplicar mitigaciones según CISA.")
        due     = vuln.get("dueDate", "")
        due_str = f" (fecha límite: {due})" if due else ""

        results.append({
            "titulo":             f"[CISA KEV] {cve_id} — {name}",
            "tipo":               "0-day / Exploit activo",
            "criticidad":         "CRÍTICA",
            "resumen":            f"{vendor} {product}: {desc}{due_str}",
            "cve_id":             cve_id,
            "cvss":               None,
            "sistemas_afectados": f"{vendor} — {product}",
            "url":                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "recomendacion":      action,
        })

        if len(results) >= MAX_CISA:
            break

    log.info(f"CISA KEV: {len(results)} entradas recientes")
    return results


# ── Fuente 3: RSS ──────────────────────────────────────────────────────────────

RSS_FEEDS = [
    {"url": "https://www.bleepingcomputer.com/feed/",         "fuente": "BleepingComputer", "tipo": "Brecha / Malware"},
    {"url": "https://feeds.feedburner.com/TheHackersNews",    "fuente": "The Hacker News",  "tipo": "Vulnerabilidad"},
]

KEYWORDS = [
    "vulnerability", "exploit", "breach", "ransomware", "malware",
    "zero-day", "0-day", "CVE", "hack", "attack", "critical", "patch",
    "vulnerabilidad", "brecha", "ataque", "parchear",
]


def fetch_rss():
    log.info("Consultando feeds RSS...")
    cutoff  = datetime.now(timezone.utc) - timedelta(hours=LOOKBACK_HOURS)
    results = []

    for feed_cfg in RSS_FEEDS:
        feed = feedparser.parse(feed_cfg["url"])
        for entry in feed.entries:
            title   = entry.get("title", "")
            summary = entry.get("summary", entry.get("description", ""))
            link    = entry.get("link", "")

            text = (title + " " + summary).lower()
            if not any(kw.lower() in text for kw in KEYWORDS):
                continue

            published = entry.get("published_parsed") or entry.get("updated_parsed")
            if published:
                pub_dt = datetime(*published[:6], tzinfo=timezone.utc)
                if pub_dt < cutoff:
                    continue

            clean = re.sub(r"<[^>]+>", "", summary).strip()
            clean = clean[:250] + ("..." if len(clean) > 250 else "")

            results.append({
                "titulo":             title,
                "tipo":               feed_cfg["tipo"],
                "criticidad":         "ALTA",
                "resumen":            clean or "Ver enlace para más detalles.",
                "cve_id":             None,
                "cvss":               None,
                "sistemas_afectados": "Ver artículo",
                "url":                link,
                "recomendacion":      f"Leer el artículo completo en {feed_cfg['fuente']}.",
            })

    results = results[:MAX_NEWS]
    log.info(f"RSS: {len(results)} noticias relevantes")
    return results


# ── Ordenar por criticidad ─────────────────────────────────────────────────────

CRITICIDAD_ORDER = {"CRÍTICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3}


def sort_noticias(noticias):
    return sorted(noticias, key=lambda n: CRITICIDAD_ORDER.get(n["criticidad"], 9))


# ── Construir mensaje Telegram (MarkdownV2) ────────────────────────────────────

CRIT_EMOJI = {"CRÍTICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAJA": "🟢"}
TIPO_EMOJI = {
    "CVE":                    "🔒",
    "Brecha / Malware":       "💾",
    "Vulnerabilidad":         "⚠️",
    "0-day / Exploit activo": "🚨",
    "Ransomware":             "💀",
}


def build_telegram_message(noticias):
    fecha   = datetime.now().strftime("%d/%m/%Y")
    total   = len(noticias)
    criticas = sum(1 for n in noticias if n["criticidad"] == "CRÍTICA")
    altas    = sum(1 for n in noticias if n["criticidad"] == "ALTA")

    msg  = "🛡️ *CYBERSEC DAILY BRIEFING*\n"
    msg += "━━━━━━━━━━━━━━━━━━━━━\n"
    msg += f"📅 {escape_md(fecha)} \\| {total} alertas detectadas\n"
    if criticas:
        msg += f"🔴 {criticas} críticas  🟠 {altas} altas\n"
    msg += "━━━━━━━━━━━━━━━━━━━━━\n\n"

    for i, n in enumerate(noticias, 1):
        ec = CRIT_EMOJI.get(n["criticidad"], "⚪")
        et = TIPO_EMOJI.get(n["tipo"], "📌")

        msg += f"{et} *\\[{escape_md(n['tipo'].upper())}\\]* {ec} {escape_md(n['criticidad'])}\n"
        msg += f"*{i}\\. {escape_md(n['titulo'])}*\n\n"
        msg += f"📋 {escape_md(n['resumen'])}\n\n"

        if n.get("cve_id"):
            msg += f"🔖 CVE: `{n['cve_id']}`"
            if n.get("cvss"):
                msg += f" \\| CVSS: *{escape_md(n['cvss'])}*"
            msg += "\n"

        if n.get("sistemas_afectados") not in (None, "null", ""):
            msg += f"💻 {escape_md(n['sistemas_afectados'])}\n"

        msg += f"✅ {escape_md(n['recomendacion'])}\n"
        msg += f"🔗 [Leer más]({n['url']})\n"
        msg += "━━━━━━━━━━━━━━━━━━━━━\n\n"

    msg += "_🤖 Generado por CyberSec Scraper_\n"
    msg += "_Fuentes: NVD NIST · CISA KEV · BleepingComputer · The Hacker News_"

    return msg, fecha, total, criticas, altas


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    noticias  = []
    noticias += fetch_cisa_kev()
    noticias += fetch_nvd()
    noticias += fetch_rss()
    noticias  = sort_noticias(noticias)

    msg, fecha, total, criticas, altas = build_telegram_message(noticias)

    output = {
        "mensaje":       msg,
        "fecha":         fecha,
        "total_alertas": total,
        "criticas":      criticas,
        "altas":         altas,
        "noticias":      noticias,
    }

    print(json.dumps(output, ensure_ascii=False))


if __name__ == "__main__":
    main()