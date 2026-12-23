from modele import Statut

NOTES = [(90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")]


def calculer_score(verifications):
    score = 100
    for v in verifications:
        if v.statut == Statut.PROBLEME:
            score -= v.poids
        elif v.statut == Statut.ATTENTION:
            score -= v.poids // 2
    return max(score, 0)


def noter(verifications):
    """Renvoie (lettre, score sur 100)."""
    score = calculer_score(verifications)
    if any(v.bloquant and v.statut == Statut.PROBLEME for v in verifications):
        return "F", score
    for seuil, lettre in NOTES:
        if score >= seuil:
            return lettre, score
    return "F", score