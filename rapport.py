import html
import re
from datetime import datetime
from pathlib import Path

from modele import Statut

COULEURS = {Statut.OK: "#1e8e3e", Statut.ATTENTION: "#b26a00", Statut.PROBLEME: "#d93025", Statut.INFO: "#1a73e8"}
LIBELLES = {Statut.OK: "OK", Statut.ATTENTION: "À améliorer", Statut.PROBLEME: "Problème", Statut.INFO: "Info"}
COULEURS_NOTE = {"A": "#1e8e3e", "B": "#4f8f1e", "C": "#b26a00", "D": "#c2560c", "E": "#d93025", "F": "#a50e0e"}

CSS = """
body { font-family: Segoe UI, Arial, sans-serif; max-width: 960px; margin: 32px auto; padding: 0 16px;
       color: #1f2328; background: #f6f8f7; }
.entete { display: flex; align-items: center; gap: 24px; }
.note { width: 110px; height: 110px; border-radius: 22px; color: #fff; font-size: 64px; font-weight: 700;
        display: flex; align-items: center; justify-content: center; }
h1 { margin: 0; }
.date { color: #59636e; margin: 4px 0 0; }
table { border-collapse: collapse; width: 100%; margin: 24px 0; background: #fff; }
th, td { border-bottom: 1px solid #d8dee4; padding: 10px; text-align: left; vertical-align: top; }
th { background: #eef2f0; }
.statut { font-weight: 700; white-space: nowrap; }
li { margin-bottom: 8px; }
footer { color: #59636e; font-size: 0.9em; margin-top: 32px; }
"""


def e(texte):
    return html.escape(str(texte))


def generer_html(hote, verifications, lettre, score):
    date = datetime.now().strftime("%d/%m/%Y à %H:%M")
    lignes = "".join(
        f"<tr><td>{e(v.categorie)}</td><td>{e(v.nom)}</td>"
        f"<td class='statut' style='color:{COULEURS[v.statut]}'>{LIBELLES[v.statut]}</td>"
        f"<td>{e(v.detail)}</td></tr>"
        for v in verifications)
    a_corriger = [v for v in verifications
                  if v.conseil and v.statut in (Statut.ATTENTION, Statut.PROBLEME)]
    if a_corriger:
        conseils = "<h2>À corriger</h2><ul>" + "".join(
            f"<li><b>{e(v.nom)}</b> : {e(v.conseil)}</li>" for v in a_corriger) + "</ul>"
    else:
        conseils = "<p>Aucune correction nécessaire.</p>"

    return f"""<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>Sécurité de {e(hote)}</title><style>{CSS}</style></head>
<body>
<div class="entete">
  <div class="note" style="background:{COULEURS_NOTE[lettre]}">{lettre}</div>
  <div><h1>{e(hote)}</h1><p class="date">Analysé le {date} · score {score}/100</p></div>
</div>
<table>
<tr><th>Catégorie</th><th>Vérification</th><th>Statut</th><th>Détail</th></tr>
{lignes}
</table>
{conseils}
<footer>Analyse passive : seules les informations envoyées à tout visiteur ont été lues.</footer>
</body>
</html>"""


def enregistrer_rapport(hote, verifications, lettre, score, dossier="rapports"):
    Path(dossier).mkdir(exist_ok=True)
    nom = re.sub(r"[^A-Za-z0-9.-]", "_", hote)
    chemin = Path(dossier) / f"{nom}_{datetime.now():%Y-%m-%d_%H-%M-%S}.html"
    chemin.write_text(generer_html(hote, verifications, lettre, score), encoding="utf-8")
    return chemin