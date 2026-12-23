from dataclasses import dataclass
from enum import Enum


class Statut(Enum):
    OK = "ok"
    ATTENTION = "attention"
    PROBLEME = "probleme"
    INFO = "info"           # simple information, ne compte pas dans la note


@dataclass
class Verification:
    categorie: str          # "TLS", "HTTP", "En-têtes", "Cookies"
    nom: str
    statut: Statut
    detail: str
    conseil: str = ""
    poids: int = 10         # points retirés si PROBLEME (la moitié si ATTENTION)
    bloquant: bool = False  # un problème bloquant donne directement la note F