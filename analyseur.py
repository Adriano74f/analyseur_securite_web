from rapport import enregistrer_rapport
import sys
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from modele import Statut, Verification
from notation import noter
from verifications.http import verifier_http
from verifications.tls import verifier_certificat, verifier_versions

COULEURS = {Statut.OK: "green", Statut.ATTENTION: "yellow", Statut.PROBLEME: "red", Statut.INFO: "cyan"}
LIBELLES = {Statut.OK: "OK", Statut.ATTENTION: "À améliorer", Statut.PROBLEME: "Problème", Statut.INFO: "Info"}

console = Console()


def normaliser(adresse):
    """'exemple.fr' -> ('exemple.fr', 443, 'https://exemple.fr/')"""
    if "://" not in adresse:
        adresse = "https://" + adresse
    url = urlparse(adresse)
    if not url.hostname:
        raise ValueError(f"Adresse invalide : {adresse}")
    return url.hostname, url.port or 443, f"https://{url.netloc}{url.path or '/'}"


def analyser(adresse):
    hote, port, url = normaliser(adresse)
    verifications = verifier_certificat(hote, port)
    if not verifications[0].bloquant:
        verifications += verifier_versions(hote, port)
    try:
        verifications += verifier_http(hote, url)
    except requests.RequestException as erreur:
        verifications.append(Verification(
            "HTTP", "Page d'accueil", Statut.PROBLEME,
            f"Page inaccessible ({erreur.__class__.__name__}).", poids=0))
    return hote, verifications


def afficher(hote, verifications, lettre, score):
    chemin = enregistrer_rapport(hote, verifications, lettre, score)
    console.print(f"Rapport HTML : [bold]{escape(str(chemin))}[/]")
    table = Table(title=f"Analyse de {hote}")
    for colonne in ("Catégorie", "Vérification", "Statut", "Détail"):
        table.add_column(colonne)
    for v in verifications:
        table.add_row(v.categorie, v.nom, f"[{COULEURS[v.statut]}]{LIBELLES[v.statut]}[/]", escape(v.detail))
    console.print(table)

    couleur = "green" if lettre in "AB" else "yellow" if lettre in "CD" else "red"
    texte = f"[bold {couleur}]Note : {lettre}[/]   ({score}/100)"
    a_corriger = [v for v in verifications
                  if v.conseil and v.statut in (Statut.ATTENTION, Statut.PROBLEME)]
    if a_corriger:
        texte += "\n\n[bold]À corriger :[/]\n" + "\n".join(
            f"• {escape(v.nom)} : {escape(v.conseil)}" for v in a_corriger)
    console.print(Panel(texte, title=hote, border_style=couleur))


def main():
    adresses = sys.argv[1:] or [input("Adresse du site : ").strip()]
    bilan = []
    for adresse in adresses:
        try:
            with console.status(f"Analyse de {adresse}…"):
                hote, verifications = analyser(adresse)
        except ValueError as erreur:
            console.print(f"[red]{escape(str(erreur))}[/]")
            continue
        lettre, score = noter(verifications)
        afficher(hote, verifications, lettre, score)
        bilan.append((hote, lettre, score))

    if len(bilan) > 1:
        table = Table(title="Comparaison")
        for colonne in ("Site", "Note", "Score"):
            table.add_column(colonne)
        for hote, lettre, score in sorted(bilan, key=lambda b: -b[2]):
            table.add_row(hote, lettre, f"{score}/100")
        console.print(table)


if __name__ == "__main__":
    main()