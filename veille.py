import os
import pathlib
import smtplib
import ssl
from collections import Counter
from datetime import datetime, timedelta, timezone
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from zoneinfo import ZoneInfo

import feedparser
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import requests  # noqa: E402
from google import genai  # noqa: E402

MODELE = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
BLEU, ORANGE, GRIS = "#1F5FAD", "#D9730D", "#555555"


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


def get_kev_all():
    r = requests.get(KEV_URL, timeout=60)
    r.raise_for_status()
    return r.json()["vulnerabilities"]


def kev_recent(vulns):
    limite = (datetime.now(timezone.utc) - timedelta(days=3)).date().isoformat()
    return [
        f"{v['cveID']} - {v['vendorProject']} {v['product']} : "
        f"{v['shortDescription'][:250]}"
        for v in vulns
        if v["dateAdded"] >= limite
    ]


def get_rss(urls, n=6):
    items = []
    for u in urls:
        try:
            feed = feedparser.parse(u)
            if not feed.entries:
                print(f"RSS vide : {u}")
            for e in feed.entries[:n]:
                items.append(f"{e.title} - {e.link}")
        except Exception as exc:
            print(f"RSS ignore ({u}): {exc}")
    return items


def safe(fn, nom, defaut):
    try:
        return fn()
    except Exception as exc:
        print(f"{nom} indisponible : {exc}")
        return defaut


# ---------- 2. GRAPHIQUES ----------

def graphiques(vulns, dossier):
    """Deux graphiques a partir du catalogue KEV (aucun appel supplementaire)."""
    dossier.mkdir(exist_ok=True)
    aujourdhui = datetime.now(timezone.utc).date()
    fichiers = {}

    # 1. Ajouts KEV par semaine (12 dernieres semaines)
    semaines = Counter()
    for v in vulns:
        d = datetime.strptime(v["dateAdded"], "%Y-%m-%d").date()
        delta = (aujourdhui - d).days
        if 0 <= delta < 84:
            semaines[delta // 7] += 1
    ordre = list(range(11, -1, -1))
    valeurs = [semaines.get(i, 0) for i in ordre]
    etiq = [(aujourdhui - timedelta(days=7 * i)).strftime("%d/%m") for i in ordre]
    fig, ax = plt.subplots(figsize=(7, 3.2), dpi=110)
    ax.bar(etiq, valeurs, color=BLEU)
    ax.set_title("Failles exploitees ajoutees au CISA KEV (par semaine)", fontsize=11)
    ax.set_ylabel("Nombre")
    ax.tick_params(axis="x", labelrotation=45, labelsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(dossier / "kev_semaine.png")
    plt.close(fig)
    fichiers["kev_semaine"] = "kev_semaine.png"

    # 2. Top 6 editeurs touches sur 30 jours
    comp = Counter(
        v["vendorProject"] for v in vulns
        if (aujourdhui - datetime.strptime(v["dateAdded"], "%Y-%m-%d").date()).days <= 30
    ).most_common(6)
    if comp:
        noms = [c[0][:22] for c in comp][::-1]
        nb = [c[1] for c in comp][::-1]
        fig, ax = plt.subplots(figsize=(7, 3.2), dpi=110)
        ax.barh(noms, nb, color=ORANGE)
        ax.set_title("Editeurs les plus touches (KEV, 30 jours)", fontsize=11)
        ax.set_xlabel("Failles exploitees")
        ax.spines[["top", "right"]].set_visible(False)
        fig.tight_layout()
        fig.savefig(dossier / "kev_editeurs.png")
        plt.close(fig)
        fichiers["kev_editeurs"] = "kev_editeurs.png"
    return fichiers


# ---------- 3. RESUME IA (GEMINI) ----------

def resumer(donnees):
    client = genai.Client()  # lit GEMINI_API_KEY
    prompt = f"""Tu rediges un brief matinal en francais pour un etudiant
en informatique, reseaux et cybersecurite.

Donnees brutes :
{donnees}

Format HTML simple (h2, ul, li, a). Sections :
1. Failles activement exploitees (CISA KEV)
2. CVE critiques du jour (priorise les plus dangereuses, impact en 1 phrase)
3. Alertes et avis CERT-FR (si presents)
4. Actus cybersecurite
5. Innovations tech

Sois concis. Garde les liens. N'invente rien.
Reponds uniquement avec le HTML, sans balise markdown."""
    rep = client.models.generate_content(model=MODELE, contents=prompt)
    texte = rep.text or ""
    return texte.replace("```html", "").replace("```", "").strip()


def bloc_graphiques(fichiers, mode):
    if not fichiers:
        return ""
    html = "<h2>Statistiques</h2>"
    for cle, nom in fichiers.items():
        src = f"cid:{cle}" if mode == "mail" else nom
        html += f'<p><img src="{src}" alt="{cle}" style="max-width:100%"></p>'
    return html


# ---------- 4. ARCHIVE ----------

def archiver(html_brief, fichiers_graph, dossier_jour, jour):
    page = (
        '<!doctype html><html lang="fr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Veille {jour}</title></head><body>"
        f"{html_brief}{bloc_graphiques(fichiers_graph, 'archive')}</body></html>"
    )
    (dossier_jour / "index.html").write_text(page, encoding="utf-8")


# ---------- 5. ENVOI ----------

def envoyer(html_brief, fichiers_graph, dossier_jour):
    exp = os.environ["GMAIL_USER"]
    mdp = os.environ["GMAIL_APP_PASSWORD"]
    dest = os.environ.get("MAIL_TO") or exp
    destinataires = [a.strip() for a in dest.split(",") if a.strip()]

    msg = MIMEMultipart("related")
    msg["Subject"] = f"Veille tech & secu - {datetime.now():%d/%m/%Y}"
    msg["From"] = exp
    msg["To"] = ", ".join(destinataires)
    corps = html_brief + bloc_graphiques(fichiers_graph, "mail")
    msg.attach(MIMEText(corps, "html", "utf-8"))
    for cle, nom in fichiers_graph.items():
        img = MIMEImage((dossier_jour / nom).read_bytes(), "png")
        img.add_header("Content-ID", f"<{cle}>")
        img.add_header("Content-Disposition", "inline", filename=nom)
        msg.attach(img)

    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx) as s:
        s.login(exp, mdp)
        s.send_message(msg, to_addrs=destinataires)


# ---------- MAIN ----------

if __name__ == "__main__":
    jour = datetime.now(ZoneInfo("Europe/Paris")).strftime("%Y-%m-%d")
    dossier_jour = pathlib.Path("archives") / jour
    dossier_jour.mkdir(parents=True, exist_ok=True)

    kev = safe(get_kev_all, "CISA KEV", [])
    cert = get_rss([
        "https://www.cert.ssi.gouv.fr/alerte/feed/",
        "https://www.cert.ssi.gouv.fr/avis/feed/",
    ], n=4)
    sec = get_rss([
        "https://www.bleepingcomputer.com/feed/",
        "https://feeds.feedburner.com/TheHackersNews",
        "https://krebsonsecurity.com/feed/",
        "https://isc.sans.edu/rssfeed.xml",
    ], n=4)
    tech = get_rss([
        "https://feeds.arstechnica.com/arstechnica/technology-lab",
        "https://hnrss.org/frontpage?points=200",
    ])
    nvd = safe(get_nvd_critical, "NVD", ["(source NVD indisponible aujourd'hui)"])
    kev_txt = kev_recent(kev) if kev else ["(source CISA KEV indisponible aujourd'hui)"]

    donnees = (
        "## KEV\n" + "\n".join(kev_txt)
        + "\n\n## NVD CRITICAL\n" + "\n".join(nvd)
        + "\n\n## CERT-FR\n" + "\n".join(cert)
        + "\n\n## ACTUS SECU\n" + "\n".join(sec)
        + "\n\n## ACTUS TECH\n" + "\n".join(tech)
    )
    html = resumer(donnees)
    fichiers = safe(lambda: graphiques(kev, dossier_jour), "Graphiques", {}) if kev else {}
    archiver(html, fichiers, dossier_jour, jour)
    envoyer(html, fichiers, dossier_jour)
    print("Mail envoye.")
