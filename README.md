# Analyseur de sécurité web

Outil en ligne de commande, écrit en Python, qui analyse la sécurité d'un site web à partir de son adresse : certificat et versions TLS, redirection HTTPS, en-têtes de sécurité et cookies. Il attribue une **note de A à F**, explique chaque point en langage clair et propose les corrections à apporter.

> Projet PPE — Bachelor 3, blocs de compétences réseaux, développement et cybersécurité.

```
python analyseur.py wikipedia.org github.com
```

## Fonctionnalités

- **12 vérifications** réparties en 4 catégories (TLS, HTTP, en-têtes, cookies).
- **Note de A à F** et score sur 100, avec la liste des corrections à apporter.
- **Comparaison** de plusieurs sites en une seule commande.
- **Rapport HTML** daté pour chaque site analysé.
- **17 tests automatiques** (`pytest`), qui fonctionnent sans réseau.
- **Analyse passive** : l'outil lit uniquement ce que n'importe quel navigateur reçoit en visitant le site. Aucune attaque, aucun scan de ports.

## Les vérifications

| Catégorie | Vérification | Ce qui est contrôlé |
|---|---|---|
| TLS | Certificat | Validité, émetteur, correspondance avec le nom de domaine |
| TLS | Expiration | Nombre de jours avant l'expiration |
| TLS | Versions obsolètes | Refus de TLS 1.0 et TLS 1.1 |
| TLS | TLS 1.3 | Prise en charge de la version la plus récente |
| HTTP | Redirection vers HTTPS | La version HTTP renvoie vers HTTPS |
| En-têtes | HSTS | `Strict-Transport-Security` présent, durée d'au moins 6 mois |
| En-têtes | Content-Security-Policy | Présente, sans `'unsafe-inline'` ni `'unsafe-eval'` pour les scripts |
| En-têtes | Anti-clickjacking | `X-Frame-Options` ou `frame-ancestors` dans la CSP |
| En-têtes | X-Content-Type-Options | Valeur `nosniff` |
| En-têtes | Referrer-Policy | Présent |
| En-têtes | Fuite d'informations | Versions de logiciels affichées (`Server`, `X-Powered-By`) |
| Cookies | Cookies | Attributs `Secure`, `HttpOnly` et `SameSite` |

## Calcul de la note

Chaque vérification a un poids. Le score part de 100 :
- un **problème** retire tout le poids de la vérification ;
- un point **à améliorer** en retire la moitié ;
- une **information** ne compte pas.

| Score | Note |
|---|---|
| 90 et plus | A |
| 80 à 89 | B |
| 65 à 79 | C |
| 50 à 64 | D |
| 35 à 49 | E |
| moins de 35 | F |

Un certificat invalide ou une connexion HTTPS impossible donne **directement la note F**, quel que soit le score.

## Installation

```powershell
git clone https://github.com/Adriano74f/analyseur-securite-web.git
cd analyseur-securite-web
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

## Utilisation

```powershell
# Un site
python analyseur.py exemple.fr

# Plusieurs sites, avec un tableau de comparaison
python analyseur.py wikipedia.org github.com exemple.fr

# Sans argument, l'adresse est demandée
python analyseur.py
```

L'adresse peut être donnée avec ou sans `https://`, avec un chemin ou un port (`https://site.fr:8443`). Les rapports HTML sont enregistrés dans le dossier `rapports/`.

Pour tester des sites volontairement mal configurés, utilisez **badssl.com**, prévu pour ça : `expired.badssl.com`, `self-signed.badssl.com`, `wrong.host.badssl.com`, `http.badssl.com`.

## Structure du projet

```
analyseur-securite-web/
├── analyseur.py          # point d'entrée : analyse, affichage, comparaison
├── modele.py             # Statut et Verification
├── notation.py           # calcul du score et de la note
├── rapport.py            # rapport HTML
├── verifications/
│   ├── tls.py            # certificat, expiration, versions TLS
│   └── http.py           # redirection, en-têtes de sécurité, cookies
├── tests/
│   └── test_analyses.py  # 17 tests automatiques
├── pytest.ini
└── requirements.txt
```

Les fonctions d'analyse (`analyser_hsts`, `analyser_csp`, `analyser_cookies`…) reçoivent le texte d'un en-tête et renvoient un résultat : elles se testent sans connexion réseau.

## Tests

```powershell
python -m pytest -v
```

Les tests couvrent l'analyse des en-têtes (HSTS, CSP, anti-clickjacking, fuite de version), des cookies, le calcul de la note et la lecture des adresses.

## Limites

- Seule la **page analysée** est examinée : une autre page du site peut avoir d'autres en-têtes.
- La redirection HTTP → HTTPS est testée sur la **racine du domaine**, pas sur le chemin donné.
- Une CSP définie dans une balise `<meta>` du HTML n'est pas détectée.
- La **liste de préchargement HSTS** des navigateurs n'est pas prise en compte.
- Le test des versions TLS 1.0 et 1.1 dépend de ce que la bibliothèque SSL du PC accepte d'essayer.
- Le résultat dépend du réseau utilisé : un réseau filtré peut couper certaines connexions.
- La note est un indicateur simplifié, pas un audit de sécurité complet.

## Pistes d'amélioration

- Analyser plusieurs pages d'un même site.
- Tester la redirection HTTPS sur le chemin exact.
- Lire la CSP déclarée dans le HTML.
- Vérifier la présence du domaine dans la liste de préchargement HSTS.
- Export JSON et suivi de l'évolution de la note dans le temps.
