import re

import requests
import urllib3

from modele import Statut, Verification

DELAI = 10
ENTETES_REQUETE = {"User-Agent": "analyseur-securite-web/1.0 (projet etudiant)"}
SIX_MOIS = 15552000  # secondes


# ---------- Fonctions d'analyse (testables sans réseau) ----------

def directives_csp(valeur):
    directives = {}
    for morceau in (valeur or "").split(";"):
        mots = morceau.strip().split()
        if mots:
            directives[mots[0].lower()] = [m.lower() for m in mots[1:]]
    return directives


def analyser_hsts(valeur):
    if not valeur:
        return Verification(
            "En-têtes", "HSTS", Statut.PROBLEME,
            "Absent : rien n'oblige le navigateur à toujours utiliser HTTPS.",
            "Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains", poids=15)
    trouve = re.search(r"max-age\s*=\s*\"?(\d+)", valeur, re.IGNORECASE)
    age = int(trouve.group(1)) if trouve else 0
    if age >= SIX_MOIS:
        return Verification("En-têtes", "HSTS", Statut.OK, f"Présent ({age // 86400} jours).")
    return Verification(
        "En-têtes", "HSTS", Statut.ATTENTION, f"Durée trop courte ({age // 86400} jours).",
        "Mettre un max-age d'au moins 6 mois (15552000).", poids=15)


def analyser_csp(valeur):
    if not valeur:
        return Verification(
            "En-têtes", "Content-Security-Policy", Statut.PROBLEME,
            "Absente : une injection de script (XSS) a plus de chances de réussir.",
            "Définir une politique, par exemple Content-Security-Policy: default-src 'self'", poids=10)
    directives = directives_csp(valeur)
    scripts = directives.get("script-src", directives.get("default-src", []))
    risques = [m for m in ("'unsafe-inline'", "'unsafe-eval'") if m in scripts]
    if risques:
        return Verification(
            "En-têtes", "Content-Security-Policy", Statut.ATTENTION,
            f"Présente, mais autorise {' et '.join(risques)} pour les scripts.",
            "Retirer 'unsafe-inline' et 'unsafe-eval' des scripts.", poids=10)
    return Verification("En-têtes", "Content-Security-Policy", Statut.OK, "Présente.")


def analyser_clickjacking(x_frame, csp):
    if "frame-ancestors" in directives_csp(csp) or (x_frame or "").strip().upper() in ("DENY", "SAMEORIGIN"):
        return Verification("En-têtes", "Anti-clickjacking", Statut.OK,
                            "Le site ne peut pas être intégré dans une page piégée.")
    return Verification(
        "En-têtes", "Anti-clickjacking", Statut.PROBLEME,
        "Le site peut être affiché dans une autre page (clickjacking).",
        "Ajouter X-Frame-Options: DENY ou frame-ancestors 'none' dans la CSP.", poids=10)


def analyser_nosniff(valeur):
    if (valeur or "").strip().lower() == "nosniff":
        return Verification("En-têtes", "X-Content-Type-Options", Statut.OK, "nosniff présent.")
    return Verification(
        "En-têtes", "X-Content-Type-Options", Statut.ATTENTION,
        "Absent : le navigateur peut deviner le type des fichiers.",
        "Ajouter X-Content-Type-Options: nosniff", poids=5)


def analyser_referrer(valeur):
    if valeur:
        return Verification("En-têtes", "Referrer-Policy", Statut.OK, f"Présent ({valeur}).")
    return Verification(
        "En-têtes", "Referrer-Policy", Statut.ATTENTION,
        "Absent : l'adresse complète des pages peut fuiter vers d'autres sites.",
        "Ajouter Referrer-Policy: strict-origin-when-cross-origin", poids=5)


def analyser_fuite(server, powered_by):
    annonces = []
    if server and any(c.isdigit() for c in server):
        annonces.append(server)
    if powered_by:
        annonces.append(powered_by)
    if annonces:
        return Verification(
            "En-têtes", "Fuite d'informations", Statut.ATTENTION,
            f"Le serveur annonce sa technologie : {', '.join(annonces)}.",
            "Masquer les versions dans les en-têtes Server et X-Powered-By.", poids=5)
    return Verification("En-têtes", "Fuite d'informations", Statut.OK, "Aucune version de logiciel affichée.")


def attributs_cookie(chaine):
    morceaux = [m.strip() for m in chaine.split(";")]
    nom = morceaux[0].split("=", 1)[0]
    attributs = {m.split("=", 1)[0].lower() for m in morceaux[1:] if m}
    return nom, attributs


def analyser_cookies(cookies):
    if not cookies:
        return Verification("Cookies", "Cookies", Statut.INFO,
                            "Aucun cookie déposé à l'arrivée sur le site.", poids=0)
    defauts = []
    for chaine in cookies:
        nom, attributs = attributs_cookie(chaine)
        manquants = [a for a in ("secure", "httponly", "samesite") if a not in attributs]
        if manquants:
            defauts.append(f"{nom} (sans {', '.join(manquants)})")
    if not defauts:
        return Verification("Cookies", "Cookies", Statut.OK,
                            f"{len(cookies)} cookie(s), tous avec Secure, HttpOnly et SameSite.")
    return Verification(
        "Cookies", "Cookies", Statut.ATTENTION,
        f"{len(defauts)} cookie(s) sur {len(cookies)} mal protégé(s) : {'; '.join(defauts[:3])}.",
        "Ajouter Secure, HttpOnly et SameSite=Lax (HttpOnly sauf si le JavaScript doit lire le cookie).",
        poids=10)


# ---------- Requêtes vers le site ----------

def verifier_redirection(hote):
    try:
        reponse = requests.get(f"http://{hote}", timeout=DELAI, headers=ENTETES_REQUETE)
    except requests.exceptions.SSLError:
        # L'erreur vient de la page HTTPS atteinte après la redirection
        return Verification("HTTP", "Redirection vers HTTPS", Statut.OK,
                            "HTTP redirige vers HTTPS (certificat HTTPS invalide : voir plus haut).")
    except requests.RequestException:
        return Verification("HTTP", "Redirection vers HTTPS", Statut.INFO,
                            "Le site ne répond pas en HTTP (port 80) : rien à rediriger.", poids=0)
    if reponse.url.startswith("https://"):
        return Verification("HTTP", "Redirection vers HTTPS", Statut.OK, "HTTP redirige vers HTTPS.")
    return Verification(
        "HTTP", "Redirection vers HTTPS", Statut.PROBLEME,
        "La version HTTP du site s'affiche sans chiffrement.",
        "Rediriger tout le trafic HTTP vers HTTPS (code 301).", poids=15)


def recuperer_page(url):
    try:
        return requests.get(url, timeout=DELAI, headers=ENTETES_REQUETE)
    except requests.exceptions.SSLError:
        # Certificat invalide (déjà signalé) : on récupère quand même les en-têtes
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return requests.get(url, timeout=DELAI, headers=ENTETES_REQUETE, verify=False)


def cookies_deposes(reponse):
    cookies = []
    for r in [*reponse.history, reponse]:
        cookies.extend(r.raw.headers.getlist("Set-Cookie"))
    return cookies


def verifier_http(hote, url):
    resultats = [verifier_redirection(hote)]
    reponse = recuperer_page(url)
    h = reponse.headers
    resultats += [
        analyser_hsts(h.get("Strict-Transport-Security")),
        analyser_csp(h.get("Content-Security-Policy")),
        analyser_clickjacking(h.get("X-Frame-Options"), h.get("Content-Security-Policy")),
        analyser_nosniff(h.get("X-Content-Type-Options")),
        analyser_referrer(h.get("Referrer-Policy")),
        analyser_fuite(h.get("Server"), h.get("X-Powered-By")),
        analyser_cookies(cookies_deposes(reponse)),
    ]
    return resultats