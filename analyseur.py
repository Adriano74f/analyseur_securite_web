import sys
from urllib.parse import urlparse

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from modele import Statut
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


def afficher(hote, verifications):
    table = Table(title=f"Analyse de {hote}")
    for colonne in ("Catégorie", "Vérification", "Statut", "Détail"):
        table.add_column(colonne)
    for v in verifications:
        table.add_row(v.categorie, v.nom, f"[{COULEURS[v.statut]}]{LIBELLES[v.statut]}[/]", escape(v.detail))
    console.print(table)


def main():
    adresses = sys.argv[1:] or [input("Adresse du site : ").strip()]
    for adresse in adresses:
        try:
            hote, port, _ = normaliser(adresse)
        except ValueError as erreur:
            console.print(f"[red]{escape(str(erreur))}[/]")
            continue
        with console.status(f"Analyse TLS de {hote}…"):
            verifications = verifier_certificat(hote, port)
            if not verifications[0].bloquant:
                verifications += verifier_versions(hote, port)
        afficher(hote, verifications)


if __name__ == "__main__":
    main()