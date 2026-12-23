import socket
import ssl
import time
import warnings

from modele import Statut, Verification

DELAI = 5


def connexion_tls(hote, port, contexte):
    """Ouvre une connexion TLS et renvoie (certificat, version négociée)."""
    with socket.create_connection((hote, port), timeout=DELAI) as sock:
        with contexte.wrap_socket(sock, server_hostname=hote) as tls:
            return tls.getpeercert(), tls.version()


def nom_emetteur(cert):
    champs = dict(element[0] for element in cert.get("issuer", ()))
    return champs.get("organizationName") or champs.get("commonName") or "inconnu"


def verifier_certificat(hote, port=443):
    try:
        cert, _ = connexion_tls(hote, port, ssl.create_default_context())
    except ssl.SSLCertVerificationError as erreur:
        return [Verification(
            "TLS", "Certificat", Statut.PROBLEME,
            f"Certificat refusé : {erreur.verify_message}.",
            "Installer un certificat valide (gratuit avec Let's Encrypt) et son renouvellement automatique.",
            poids=50, bloquant=True)]
    except (OSError, ssl.SSLError) as erreur:
        return [Verification(
            "TLS", "Connexion HTTPS", Statut.PROBLEME,
            f"Connexion HTTPS impossible ({erreur.__class__.__name__}).",
            "Activer HTTPS sur le serveur.",
            poids=50, bloquant=True)]

    fin = ssl.cert_time_to_seconds(cert["notAfter"])
    jours = int((fin - time.time()) // 86400)
    date_fin = time.strftime("%d/%m/%Y", time.gmtime(fin))

    resultats = [Verification(
        "TLS", "Certificat", Statut.OK,
        f"Valide, émis par {nom_emetteur(cert)}, nom de domaine correct.")]

    if jours < 15:
        statut, conseil = Statut.PROBLEME, "Renouveler le certificat immédiatement."
    elif jours < 30:
        statut, conseil = Statut.ATTENTION, "Prévoir le renouvellement (idéalement automatique)."
    else:
        statut, conseil = Statut.OK, ""
    resultats.append(Verification(
        "TLS", "Expiration", statut,
        f"Expire le {date_fin}, dans {jours} jours.", conseil, poids=20))
    return resultats


def accepte_version(hote, port, version):
    """True si le serveur accepte cette version de TLS, False sinon, None si non testable."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        contexte = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexte.check_hostname = False
        contexte.verify_mode = ssl.CERT_NONE      # on teste seulement le protocole
        try:
            contexte.set_ciphers("ALL:@SECLEVEL=0")  # autorise les vieux protocoles côté client
        except ssl.SSLError:
            pass
        try:
            contexte.minimum_version = version
            contexte.maximum_version = version
        except ValueError:
            return None
    try:
        connexion_tls(hote, port, contexte)
        return True
    except (ssl.SSLError, OSError):
        return False


def verifier_versions(hote, port=443):
    anciennes, non_testees = [], []
    for nom, attribut, disponible in (("TLS 1.0", "TLSv1", ssl.HAS_TLSv1),
                                       ("TLS 1.1", "TLSv1_1", ssl.HAS_TLSv1_1)):
        version = getattr(ssl.TLSVersion, attribut, None)
        resultat = accepte_version(hote, port, version) if version and disponible else None
        if resultat is None:
            non_testees.append(nom)
        elif resultat:
            anciennes.append(nom)

    if anciennes:
        obsoletes = Verification(
            "TLS", "Versions obsolètes", Statut.PROBLEME,
            f"Accepte {' et '.join(anciennes)}, abandonnés par les navigateurs depuis 2020.",
            "Désactiver TLS 1.0 et 1.1 sur le serveur.", poids=20)
    elif non_testees:
        obsoletes = Verification(
            "TLS", "Versions obsolètes", Statut.INFO,
            f"Non testable depuis ce PC : {', '.join(non_testees)}.", poids=0)
    else:
        obsoletes = Verification("TLS", "Versions obsolètes", Statut.OK, "TLS 1.0 et 1.1 refusés.")

    tls13 = accepte_version(hote, port, ssl.TLSVersion.TLSv1_3)
    if tls13:
        recente = Verification("TLS", "TLS 1.3", Statut.OK, "Accepté (version la plus récente).")
    elif tls13 is False:
        recente = Verification("TLS", "TLS 1.3", Statut.ATTENTION, "Non accepté.",
                               "Activer TLS 1.3, plus rapide et plus sûr.", poids=5)
    else:
        recente = Verification("TLS", "TLS 1.3", Statut.INFO, "Non testable depuis ce PC.", poids=0)
    return [obsoletes, recente]