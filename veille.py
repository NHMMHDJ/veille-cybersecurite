import os
import pathlib
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from zoneinfo import ZoneInfo

import feedparser
import requests
from google import genai

MODELE = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")


# ---------- 1. COLLECTE ----------

def get_nvd_critical():
    fin = datetime.now(timezone.utc)
    debut = fin - timedelta(days=2)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    r = requests.get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={
            "pubStartDate": debut.strftime(fmt),
            "pubEndDate": fin.strftime(fmt),
            "cvssV3Severity": "CRITICAL",
        },
        headers=headers,
        timeout=60,
    )
    r.raise_for_status()
    out = []
    for v in r.json().get("vulnerabilities", [])[:15]:
        c = v["cve"]
        desc = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        score = ""
        m = c.get("metrics", {}).get("cvssMetricV31")
        if m:
            score = m[0]["cvssData"]["baseScore"]
        out.append(f"{c['id']} (CVSS {score}) : {desc[:300]}")
    return out


def get_cisa_kev():
    url = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
    r = requests.get(url, timeout=60)
    r.raise_for_status()
    limite = (datetime.now(timezone.utc) - timedelta(days=3)).date().isoformat()
    return [
        f"{v['cveID']} - {v['vendorProject']} {v['product']} : "
        f"{v['shortDescription'][:250]}"
        for v in r.json()["vulnerabilities"]
        if v["dateAdded"] >= limite
    ]


def get_rss(urls, n=6):
    items = []
    for u in urls:
        try:
            feed = feedparser.parse(u)
            for e in feed.entries[:n]:
                items.append(f"{e.title} - {e.link}")
        except Exception as exc:
            print(f"RSS ignore ({u}): {exc}")
    return items


def safe(fn, nom):
    try:
        return fn()
    except Exception as exc:
        print(f"{nom} indisponible : {exc}")
        return [f"(source {nom} indisponible aujourd'hui)"]


# ---------- 2. RESUME IA (GEMINI) ----------

def resumer(donnees):
    client = genai.Client()  # lit GEMINI_API_KEY
    prompt = f"""Tu rediges un brief matinal en francais pour un etudiant
en informatique, reseaux et cybersecurite.

Donnees brutes :
{donnees}

Format HTML simple (h2, ul, li, a). Sections :
1. Failles activement exploitees (CISA KEV)
2. CVE critiques du jour (priorise les plus dangereuses, impact en 1 phrase)
3. Actus cybersecurite
4. Innovations tech

Sois concis. Garde les liens. N'invente rien.
Reponds uniquement avec le HTML, sans balise markdown."""
    rep = client.models.generate_content(model=MODELE, contents=prompt)
    texte = rep.text or ""
    return texte.replace("```html", "").replace("```", "").strip()


# ---------- 3. ARCHIVE ----------

def archiver(html):
    jour = datetime.now(ZoneInfo("Europe/Paris")).strftime("%Y-%m-%d")
    dossier = pathlib.Path("archives")
    dossier.mkdir(exist_ok=True)
    page = (
        '<!doctype html><html lang="fr"><head><meta charset="utf-8">'
        f"<title>Veille {jour}</title></head><body>{html}</body></html>"
    )
    (dossier / f"{jour}.html").write_text(page, encoding="utf-8")


# ---------- 4. ENVOI ----------

def envoyer(html):
    exp = os.environ["GMAIL_USER"]
    mdp = os.environ["GMAIL_APP_PASSWORD"]
    dest = os.environ.get("MAIL_TO") or exp
    msg = MIMEText(html, "html", "utf-8")
    msg["Subject"] = f"Veille tech & secu - {datetime.now():%d/%m/%Y}"
    msg["From"] = exp
    msg["To"] = dest
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx) as s:
        s.login(exp, mdp)
        s.send_message(msg)


# ---------- MAIN ----------

if __name__ == "__main__":
    sec = get_rss([
        "https://www.bleepingcomputer.com/feed/",
        "https://feeds.feedburner.com/TheHackersNews",
    ])
    tech = get_rss([
        "https://feeds.arstechnica.com/arstechnica/technology-lab",
        "https://hnrss.org/frontpage?points=200",
    ])
    donnees = (
        "## KEV\n" + "\n".join(safe(get_cisa_kev, "CISA KEV"))
        + "\n\n## NVD CRITICAL\n" + "\n".join(safe(get_nvd_critical, "NVD"))
        + "\n\n## ACTUS SECU\n" + "\n".join(sec)
        + "\n\n## ACTUS TECH\n" + "\n".join(tech)
    )
    html = resumer(donnees)
    archiver(html)
    envoyer(html)
    print("Mail envoye.")
