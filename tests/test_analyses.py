from analyseur import normaliser
from modele import Statut, Verification
from notation import noter
from verifications.http import (analyser_clickjacking, analyser_cookies, analyser_csp,
                                analyser_fuite, analyser_hsts)


def test_hsts_absent():
    assert analyser_hsts(None).statut == Statut.PROBLEME


def test_hsts_trop_court():
    assert analyser_hsts("max-age=3600").statut == Statut.ATTENTION


def test_hsts_correct():
    assert analyser_hsts("max-age=31536000; includeSubDomains").statut == Statut.OK


def test_csp_absente():
    assert analyser_csp(None).statut == Statut.PROBLEME


def test_csp_unsafe_inline():
    assert analyser_csp("default-src 'self'; script-src 'self' 'unsafe-inline'").statut == Statut.ATTENTION


def test_csp_correcte():
    assert analyser_csp("default-src 'self'").statut == Statut.OK


def test_clickjacking_protege_par_la_csp():
    assert analyser_clickjacking(None, "frame-ancestors 'none'").statut == Statut.OK


def test_clickjacking_non_protege():
    assert analyser_clickjacking(None, None).statut == Statut.PROBLEME


def test_fuite_de_version():
    assert analyser_fuite("Apache/2.4.41", None).statut == Statut.ATTENTION


def test_cookie_bien_protege():
    assert analyser_cookies(["session=abc; Secure; HttpOnly; SameSite=Lax"]).statut == Statut.OK


def test_cookie_mal_protege():
    verification = analyser_cookies(["pref=1; Path=/"])
    assert verification.statut == Statut.ATTENTION
    assert "pref" in verification.detail


def test_aucun_cookie():
    assert analyser_cookies([]).statut == Statut.INFO


def test_note_parfaite():
    assert noter([]) == ("A", 100)


def test_note_avec_defauts():
    verifications = [
        Verification("En-têtes", "HSTS", Statut.PROBLEME, "", poids=15),
        Verification("En-têtes", "CSP", Statut.ATTENTION, "", poids=10),
    ]
    assert noter(verifications) == ("B", 80)     # 100 - 15 - 10/2


def test_probleme_bloquant_donne_f():
    verifications = [Verification("TLS", "Certificat", Statut.PROBLEME, "", poids=50, bloquant=True)]
    assert noter(verifications)[0] == "F"


def test_normaliser_ajoute_https():
    assert normaliser("exemple.fr") == ("exemple.fr", 443, "https://exemple.fr/")


def test_normaliser_garde_le_port():
    assert normaliser("https://tls-v1-0.badssl.com:1010") == (
        "tls-v1-0.badssl.com", 1010, "https://tls-v1-0.badssl.com:1010/")