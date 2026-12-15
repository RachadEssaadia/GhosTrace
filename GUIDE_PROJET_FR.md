# GhostTrace : le guide complet (en français)

> Pour GenHacks 2026 · piste **AI, Agentic Systems, Cybersecurity, and Dev Tools** · deadline **26 décembre 2026, 17 h (heure de l'Est)**.

## 1. L'idée en une phrase
Un attaquant laisse des traces qui paraissent **normales une par une** (un email, une requête DNS, une connexion). GhostTrace **relie** ces traces (graphe de connaissances + temps + anomalies) pour proposer des **campagnes candidates**, puis **explique avec des preuves** pourquoi, y compris les explications innocentes possibles.

## 2. Le parcours de l'application (ce que voit l'utilisateur)

| Étape | Page | Ce qui se passe réellement |
|---|---|---|
| ① **Données** | Data & Pipeline → *Generate* | Le générateur crée des événements normaux (≈ 90 %), des **attaques coordonnées** et des **anomalies isolées** (leurres). Vous choisissez volume, graine, nombre de campagnes. |
| ② **Attaques** | Data & Pipeline → *Attack scenarios* | On affiche les attaques injectées : utilisateurs ciblés, domaine attaquant, serveurs C2, et les **5 phases** (phishing → identifiants → DNS → C2 → post-compromission) sur une frise. Visible seulement car les données sont simulées. |
| ③ **Détection** | Data & Pipeline → *Run detection* | Pipeline : validation → graphe → règles → Isolation Forest → communautés + temps → corrélation en campagnes → SQLite. Barre de progression, historique, **snapshot automatique** avant d'écraser. |
| ④ **Investigation** | Command Center, Event Explorer, Threat Graph, Campaign Discovery | Chiffres globaux, recherche d'événements, graphe interactif (clic = détails), liste de campagnes. |
| ⑤ **Preuves & rapport** | Evidence, AI Investigator, Reports | Décomposition du score, entités partagées, explications bénignes testées sur les données, faits vs hypothèses, rapport PDF. |

## 3. Comment fonctionne chaque brique (simple)
- **Graphe** : chaque IP, domaine, URL, utilisateur, email est un nœud ; une relation (« a résolu vers », « s'est connecté à ») est une arête. NetworkX.
- **Isolation Forest** : isole les événements « bizarres » à partir de 9 caractéristiques (échecs d'authentification, destinations uniques, fréquence, rareté du domaine et de l'IP, heure / hors-heures, degré de l'utilisateur dans le graphe). Non supervisé : il ne voit jamais les étiquettes.
- **Règles** : 5 règles YAML (ex. beaucoup d'échecs d'authentification, TLD suspect).
- **Temps** : détecte des **rafales** d'événements dans une fenêtre de 60 min.
- **Score** = 0,40 graphe + 0,35 anomalie + 0,25 temps. C'est une **heuristique non calibrée**, pas une probabilité.
- **Explicabilité** : pour chaque campagne, on calcule (sans étiquettes) si l'infrastructure partagée est **rare** (peu d'utilisateurs) ou **populaire** (≥ 50 % des utilisateurs la contactent, comme Slack ou Google).

## 4. Ce qui rend le projet défendable (et honnête)
Les graphes, l'anomalie et la CTI existent déjà. Votre **valeur** est l'**intégration** et le **flux d'investigation** : *corrélation inter-événements + découverte temporelle + enquête fondée sur des preuves*. Résultat mesuré qui le montre :

- Le **score de risque** de la corrélation classe les faux positifs **au-dessus** des vraies campagnes (AUROC 0,34, pire que le hasard).
- La couche de **preuves sans étiquettes** les sépare (AUROC 1,00 sur 95 campagnes / 10 graines), **mais** sur des données synthétiques dont la structure l'avantage. À présenter comme **démonstration de méthode**, jamais comme précision de production.

Dites-le dans la vidéo : les jurys récompensent la lucidité.

## 5. Lancer le projet
```bash
python -m venv .venv && source .venv/bin/activate      # Windows : .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
Première ouverture : bouton **« Load demo & run detection »** (≈ 10 s). Tests : `pytest` (44 tests).

## 6. Plan des 11 jours restants (aujourd'hui = 15 déc.)
| Jours | Tâche |
|---|---|
| 15-16 | Relire le code, lancer l'app, `pytest`, créer le dépôt GitHub **public** (voir §7). |
| 17-19 | Répéter la démo 3 fois. Corriger ce qui gêne. Remplir la page Devpost (`GENHACKS_SUBMISSION.md`). |
| 20-22 | Enregistrer la vidéo (≤ 3 min, YouTube/Vimeo, **embedding activé**). |
| 23-24 | Ajouter chaque membre d'équipe sur Devpost, choisir la piste, soumettre. |
| 25 | **Marge de sécurité.** Ne soumettez pas le dernier jour : les retards ne sont pas jugés. |

## 7. Avoir ≥ 90 % de Python sur GitHub
Mesuré : **96,2 % Python**. Le fichier `.gitattributes` est **indispensable** : sans lui, `cytoscape.min.js` (373 Ko) dépasserait votre Python (328 Ko). Ne le supprimez pas. Ne commitez pas `.venv/` (déjà dans `.gitignore`).

## 8. Checklist de soumission
- [ ] Page projet : nom, ce que ça fait, comment c'est construit, outils
- [ ] Vidéo ≤ 3 min montrant l'application **qui fonctionne**
- [ ] Lien GitHub public
- [ ] Piste : *AI, Agentic Systems, Cybersecurity, and Dev Tools*
- [ ] Tous les membres ajoutés sur Devpost
