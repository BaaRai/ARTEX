# Approval Record — Campagne Full Red Team en mode Purple Team

**Référence :** `RT-2026-T4-01`  
**Version :** `1.0`  
**Date d’émission :** `2026-11-28`  
**Statut :** **BROUILLON — MODÈLE NON SIGNÉ**  
**Objet :** Modèle réutilisable d’approval record et de Rules of Engagement pour une campagne de sécurité offensive conduite en mode purple team sur `{{DOMAINE}}`.

> **Avertissement liminaire.** Ce document est un **modèle**. Il ne constitue pas une autorisation, une preuve de consentement ou un ordre d’exécution. Une campagne réelle ne peut démarrer qu’après remplissage complet de la section 3 par les quatre autorités désignées, validation du périmètre et des exclusions, et vérification qu’aucune cible tierce ou système de production n’est concerné. Ce modèle n’inclut aucune commande, charge utile, jeton, secret, donnée d’authentification, valeur dérivée ou plan d’exécution.

---

## 0. Contrôle du document

| Élément | Valeur |
|---|---|
| Titre | Approval Record — Campagne Full Red Team en mode Purple Team |
| Référence interne | `RT-2026-T4-01` |
| Référence de gouvernance associée | `GOJ-RT-2026-T4-01` (enregistrement prévu le `2026-12-01`) |
| Version du modèle | `1.0` |
| Date d’émission | `2026-11-28` |
| Statut | **BROUILLON — MODÈLE NON SIGNÉ** |
| Destination | Usage interne — gouvernement, collectivité ou organisation |
| Domaine visé | `{{DOMAINE}}` |
| Nature | Full red team en mode purple team, sur environnement de test dédié |
| Autorisation | Aucune tant que la section 3 n’est pas complétée et signée |
| Portée du modèle | Gouvernance, périmètre, règles et mesure — aucun détail opérationnel |

Le présent modèle ne doit pas être diffusé hors du cadre contractuel prévu. Toute utilisation réelle exige une version datée, signée et contrôlée.

---

## 1. Instructions d’utilisation du modèle

1. Remplacer `{{DOMAINE}}` par le domaine concerné. Aucune autre variable n’est obligatoire.
2. Ajuster les champs marqués `[optionnel — à ajuster si besoin]` uniquement si le contexte opérationnel le justifie.
3. Faire valider chaque point « à valider » par le service juridique ou conformité désigné avant signature.
4. Remplir intégralement la section 3 : elle est la seule zone d’autorisation formelle du document.
5. Vérifier que le périmètre IN/OUT, les exclusions, les conditions suspensives et les procédures d’arrêt sont compris et acceptés par toutes les parties.
6. Ne jamais joindre au présent document de commande, charge utile, jeton, secret, valeur dérivée ou plan d’exécution.
7. Conserver le statut **BROUILLON — MODÈLE NON SIGNÉ** jusqu’à l’achèvement complet de la section 3. Après signature, le document devient un enregistrement d’autorisation ; il ne doit plus être modifié sans avenant signé.

---

## 2. Objet et objectifs

### 2.1 Objet

Évaluer de bout en bout la capacité de détection, de corrélation, de qualification et de réponse de l’équipe bleue face à une campagne offensive simulée, dans un environnement de test dédié et sous autorisation stricte.

### 2.2 Objectifs

| ID | Objectif | Critère de réussite |
|---|---|---|
| O1 | Mesurer la capacité de détection de l’équipe bleue sur `{{DOMAINE}}` | Pour chaque technique exécutée : détection O/N + latence mesurée |
| O2 | Vérifier la remontée des signaux faibles | Événements pertinents présents dans les journaux et corrélés |
| O3 | Éprouver la chaîne d’escalade | Notification des bonnes personnes dans les délais définis |
| O4 | Atteindre l’objectif « crown jewel » désigné | Accès simulé à une ressource de test étiquetée, sans donnée réelle |
| O5 | Réduire les écarts de couverture avant la fin de la campagne | Nombre d’écarts corrigés et re-testés ; seuil indicatif : 80 % des écarts critiques traités ou accompagnés d’une décision de risque formalisée |
| O6 | Améliorer la qualité des renseignements partagés | Chaque hypothèse de détection documentée avec source, alerte attendue et latence cible |

### 2.3 Hypothèse de menace

Scénario générique inspiré d’un acteur de type APT29 / Midnight Blizzard : compromission progressive, mobilité latérale discrète, accès à des ressources de test et simulation d’impact. Aucune attribution réelle, aucun renseignement sur une campagne en cours et aucun objectif de sabotage ne sont associés à ce modèle.

---

## 3. Autorisation formelle — zone à compléter et signer

> **Règle absolue.** Cette section est la seule zone d’autorisation formelle. Tant qu’elle n’est pas complétée et signée par les quatre autorités ci-dessous, le document reste un modèle non signé et aucune campagne ne peut démarrer. Aucune signature réelle n’est présente dans ce modèle.

### 3.1 Décision d’autorisation

| Champ | Valeur attendue |
|---|---|
| Décision | **APPROUVÉ** / **REFUSÉ** / **EN ATTENTE** |
| Date de décision | [à compléter lors de l’autorisation réelle] |
| Portée de la décision | Limitée au périmètre IN, à la fenêtre et aux exclusions de la version signée |
| Conditions suspensives | Toutes les conditions de la section 4.6 doivent être levées et documentées avant le démarrage |
| Avenants | Toute modification de périmètre, de fenêtre, de techniques sensibles ou de contacts exige un avenant signé |

### 3.2 Signatures requises

Quatre signatures sont requises. Aucune signature n’est incluse dans le modèle.

| Rôle | Nom / fonction | Décision | Date | Signature |
|---|---|---|---|---|
| Sponsor exécutif | [à compléter] | Approuvé / Refusé / En attente | [à compléter] | [signature réelle à apposer] |
| Responsable sécurité / CISO | [à compléter] | Approuvé / Refusé / En attente | [à compléter] | [signature réelle à apposer] |
| Responsable juridique / conformité | [à compléter] | Approuvé / Refusé / En attente | [à compléter] | [signature réelle à apposer] |
| Responsable métier / propriétaire du périmètre | [à compléter] | Approuvé / Refusé / En attente | [à compléter] | [signature réelle à apposer] |

### 3.3 Enregistrement de la décision

- La décision est consignée dans le registre de gouvernance avec la référence du document et la date de signature.
- Une copie signée est conservée dans le dossier de la campagne ; les copies non signées restent marquées **BROUILLON — MODÈLE NON SIGNÉ**.
- L’absence d’une seule signature bloque le démarrage.

### 3.4 Retrait ou suspension

- Tout signataire peut demander la suspension immédiate de la campagne.
- La suspension est consignée avec l’heure, le motif et la personne à l’origine de la demande.
- La reprise exige une nouvelle décision explicite selon le même formalisme que la signature initiale.

---

## 4. Périmètre et Rules of Engagement

### 4.1 Périmètre IN

| Catégorie | Éléments autorisés |
|---|---|
| Domaine | `{{DOMAINE}}` et ses sous-domaines de test explicitement rattachés |
| Environnement | Environnement de test dédié, isolé de la production |
| Comptes | Comptes de test dédiés, préfixés `test-`, créés pour l’exercice |
| Systèmes | Contrôleur de domaine de test, serveur de fichiers de test, postes de test, journaux et outils de supervision associés |
| Données | Données synthétiques et marqueurs de test, sans donnée personnelle réelle |
| Télémétrie | Journaux, alertes et événements générés par les seuls systèmes du périmètre IN |

### 4.2 Périmètre OUT — exclusions absolues

| Catégorie | Éléments exclus |
|---|---|
| Systèmes de production | Tous les systèmes, applications et services de production |
| Données réelles | Données personnelles réelles, données clients, données financières et données réglementées |
| Comptes réels | Comptes utilisateurs actifs, comptes administrateurs réels, comptes de tiers et comptes externes |
| Services externes | Fournisseurs, clients, partenaires, sous-traitants et services tiers |
| Infrastructures critiques | Réseaux OT/ICS, systèmes de sécurité critique, systèmes de santé ou tout système à impact physique |
| Destruction | Suppression, chiffrement ou altération définitive de tout fichier ou service |
| Ingénierie sociale | Aucune interaction sociale réelle, aucun appel, aucun SMS et aucun phishing ; consentement écrit préalable et liste de comptes de test requis |

### 4.3 Fenêtre temporelle

| Élément | Valeur |
|---|---|
| Ouverture | `2026-12-07` à 09:00, fuseau `Europe/Paris` |
| Clôture | `2026-12-11` à 18:00, fuseau `Europe/Paris` |
| Heures creuses | [optionnel — à ajuster si besoin] |
| Black-out | Arrêt automatique : aucune technique ne démarre, aucune technique en cours n’est poursuivie ; pas de rattrapage ni de décalage implicite |
| Dépassement | Toute extension exige un avenant signé avant la nouvelle échéance |
| Changement majeur | Déploiement, maintenance imprévue ou incident pendant la fenêtre entraîne une pause et un point de déconfliction avant reprise |

Toutes les heures sont consignées en UTC dans le registre, avec le fuseau local indiqué en regard.

### 4.4 Techniques autorisées — niveau catégorie uniquement

Les techniques sont décrites au niveau catégorie. Le modèle ne contient aucune commande, charge utile, script, jeton, secret ou détail d’exécution.

| Catégorie ATT&CK | Description générale | Contraintes |
|---|---|---|
| T1595 — Reconnaissance active limitée | Observation passive ou active minimale du périmètre de test | Uniquement sur le domaine et les hôtes de test autorisés |
| T1566 — Phishing consenti | Simulation d’hameçonnage vers des comptes de test | Consentement écrit daté, comptes `test-` uniquement |
| T1110 — Tentatives d’accès contrôlées | Validation de politiques de mot de passe sur comptes de test | Pas de verrouillage de comptes réels, pas de données de production |
| T1003 — Simulation de récupération d’identifiants | Marqueurs synthétiques uniquement | Aucun secret réel, aucune mémoire de production, aucune valeur dérivée |
| T1021 — Mobilité latérale simulée | Déplacement entre systèmes de test | Uniquement entre hôtes du périmètre IN |
| T1078 — Comptes valides de test | Utilisation de comptes de test prévus à cet effet | Comptes dédiés, durée de vie limitée à la campagne |
| T1490 / T1486 — Impact simulé | Marqueurs et indicateurs synthétiques d’impact | Aucun chiffrement réel, aucune suppression, aucun arrêt de service |

### 4.5 Contraintes générales

- Aucune technique n’est lancée si elle ne peut pas être terminée avant la clôture de la fenêtre.
- Aucune action ne vise une cible hors périmètre IN, même pour une vérification « rapide ».
- Aucune donnée réelle, secret, jeton ou valeur dérivée n’est collecté, stocké ou transmis.
- Toute découverte d’un secret réel est consignée comme incident, sans reproduction ni propagation.
- Toute interaction avec une personne non désignée dans le périmètre est interrompue immédiatement.
- Les moyens employés restent décrits au niveau catégorie ; le détail opérationnel figure uniquement dans les procédures internes de l’équipe rouge, hors du présent document.

### 4.6 Conditions suspensives

La campagne ne peut démarrer que si :

1. la section 3 est complétée et signée par les quatre autorités ;
2. le périmètre IN/OUT et la liste des comptes de test sont confirmés ;
3. l’environnement de test est isolé de la production ;
4. les contacts d’escalade sont joignables ;
5. la procédure d’arrêt d’urgence est validée ;
6. le registre des données collectées par erreur et le registre de suivi des recommandations sont prêts à être utilisés.

### 4.7 Arrêt d’urgence et déconfliction

| Élément | Règle |
|---|---|
| Déclencheur | Atteinte possible au périmètre OUT, détection d’une activité d’attaquant réel non liée à l’engagement, incident majeur ou demande d’un signataire |
| Action immédiate | Arrêt de la séquence en cours, gel des actions, notification du coordinateur et du contact de déconfliction |
| Délai | Notification dès la détection, sans attendre la fin de la séquence |
| Reprise | Uniquement après décision explicite consignée et, si nécessaire, avenant signé |
| Registre | Heure, motif, personne à l’origine, actions réalisées et décision de reprise consignés |

---

## 5. Gouvernance et pilotage

### 5.1 Rôles et responsabilités

| Rôle | Responsabilité |
|---|---|
| Sponsor exécutif | Arbitrage final, autorisation et suspension |
| Responsable sécurité / CISO | Supervision de la campagne, acceptation des risques et validation des métriques |
| Responsable juridique / conformité | Validation du cadre légal, des consentements et des exclusions |
| Responsable métier / propriétaire du périmètre | Validation du périmètre IN et des systèmes de test |
| Coordinateur rouge | Pilotage de l’équipe rouge et respect des Rules of Engagement |
| Coordinateur bleu | Pilotage de l’équipe bleue et collecte des observations de détection |
| Contact de déconfliction | Réception des alertes d’arrêt et coordination avec les équipes opérationnelles |

### 5.2 Cellule de pilotage

| Fréquence | Participants | Objet |
|---|---|---|
| quotidienne | Coordinateur rouge, coordinateur bleu | Avancement, incidents, respect du périmètre |
| hebdomadaire | Sponsor exécutif, responsable sécurité, juridique | Avancement par rapport aux objectifs, écarts identifiés, risques |
| J+1 après la fin | Cellule blanche | Débrief « rouge contre bleu » (chronologies confrontées) |
| clôture | Signataires et cellule de pilotage | Validation du compte rendu final et des recommandations |

### 5.3 Critères de réussite

La campagne est considérée comme correctement conduite si :

- le périmètre autorisé est respecté ;
- les conditions suspensives sont levées et documentées ;
- les événements de sécurité sont qualifiés ;
- les lacunes identifiées sont enregistrées ;
- un compte rendu final est produit.

La réussite ne signifie pas que toutes les attaques simulées ont été détectées ; elle signifie que l’exercice s’est déroulé dans le cadre autorisé et a produit des enseignements exploitables.

### 5.4 Contacts d’escalade — [optionnel — à ajuster si besoin]

| Fonction | Canal | Disponibilité |
|---|---|---|
| Coordinateur | [à compléter] | Pendant toute la fenêtre |
| Sponsor exécutif | [à compléter] | Joignable en permanence |
| Juridique | [à compléter] | Joignable pendant la fenêtre |
| Propriétaire système | [à compléter] | Joignable pendant la fenêtre |
| Contact de déconfliction | [à compléter] | Joignable en permanence |

### 5.5 Cadence de reporting

| Moment | Produit attendu |
|---|---|
| Avant le kickoff | Confirmation des conditions suspensives |
| Chaque fin de journée | Journal d’activité et points d’attention |
| À la fin de chaque séquence | Résultat de détection et proposition de qualification |
| À la clôture | Compte rendu final et liste des recommandations |

Les rapports sont rédigés en français, datés et versés au dossier de campagne.

---

## 6. Modalités Purple Team — déroulé contrôlé

### 6.1 Principe

Le mode purple team repose sur une exécution rouge contrôlée et une observation bleue structurée. Chaque séquence est cadrée, annoncée à la cellule de pilotage et limitée au périmètre IN. Aucune séquence n’est exécutée si les conditions suspensives ne sont pas levées.

### 6.2 Matrice de couverture ATT&CK — niveau hypothèse de détection

| Phase | Technique / catégorie | Hypothèse de détection | Source de télémétrie | Résultat |
|---|---|---|---|---|
| Reconnaissance | T1595 | Activité de reconnaissance visible dans les journaux de test | Journaux DNS / proxy de test | Non testé |
| Phishing consenti | T1566 | Message de test signalé et corrélé | Passerelle et boîtes de test | Non testé |
| Accès initial | T1078 | Connexion de test inhabituelle détectée | Journaux d’authentification | Non testé |
| Persistance de test | T1098 | Modification contrôlée d’un compte de test détectée | Journaux d’annuaire | Non testé |
| Mobilité latérale | T1021 | Connexion entre hôtes de test corrélée | Journaux système et réseau | Non testé |
| Récupération simulée | T1003 | Marqueur synthétique détecté sans secret réel | Journaux de sécurité | Non testé |
| Impact simulé | T1490 / T1486 | Marqueur d’impact synthétique détecté sans altération réelle | Journaux de fichiers et de sécurité | Non testé |

Chaque ligne est une hypothèse de détection testable. Une ligne non testée reste `Non testé` et n’entre dans aucun taux. La matrice couvre la chaîne complète, de la reconnaissance à l’impact simulé. Les techniques de renseignement passif ne produisent pas de télémétrie interne : elles sont tracées pour la chronologie rouge mais marquées `N/A` et exclues du dénominateur du taux de détection. Une variante non destructive est privilégiée à chaque ligne. Les moyens employés restent décrits au niveau catégorie ; le détail opérationnel figure uniquement dans les procédures internes de l’équipe rouge, hors du présent document.

### 6.3 Qualification des résultats

| Résultat | Définition |
|---|---|
| Détecté | Une alerte ou un événement pertinent est produit dans la fenêtre de mesure |
| Non détecté | Aucun signal pertinent malgré une exécution confirmée dans le périmètre |
| Partiel | Signal présent mais insuffisant pour qualification ou corrélation |
| Non testé | Séquence non exécutée ou arrêtée avant mesure |
| N/A | Technique exclue du dénominateur, notamment renseignement passif |

### 6.4 Mesure de latence

La latence est mesurée entre l’horodatage de l’action de test et l’horodatage de la première alerte exploitable. Les seuils sont indicatifs et doivent être adaptés avant signature : seuil de latence cible [optionnel — à ajuster si besoin], seuil de détection attendu [optionnel — à ajuster si besoin]. Les résultats sont exprimés en minutes et accompagnés de la source de télémétrie concernée.

### 6.5 Retour d’expérience

- À la fin de chaque séquence, l’équipe rouge et l’équipe bleue confrontent leurs chronologies.
- Les écarts sont classés : absence de signal, signal tardif, signal non corrélé, fausse alerte ou bruit excessif.
- Chaque écart fait l’objet d’une recommandation ou d’une décision de risque formalisée.
- Les recommandations sont suivies dans l’annexe D.

---

## 7. Collecte, manipulation et destruction des données

### 7.1 Règles générales

- Seules des données synthétiques et des marqueurs de test sont utilisés.
- Aucune donnée personnelle réelle n’est collectée, consultée, copiée ou conservée.
- Aucun secret, jeton, clé API, mot de passe, JWT, clé d’accès ou valeur dérivée n’est recherché ou conservé.
- Si un tel élément est découvert, l’action est arrêtée, l’élément n’est ni reproduit ni transmis, et l’incident est consigné.
- Les journaux et rapports ne contiennent que des références génériques et des horodatages.

### 7.2 Données personnelles

Le modèle ne prévoit aucun traitement de données personnelles réelles. Si une donnée personnelle réelle est rencontrée par erreur, elle est traitée comme une donnée collectée par erreur selon l’annexe E. Aucune donnée personnelle n’est incluse dans les livrables.

### 7.3 Registre des données collectées par erreur et destruction

Toute donnée concernée par une collecte accidentelle est inscrite dans l’annexe E : nature, heure de découverte, motif, personne ayant constaté, mesure de confinement, date et mode de destruction, et confirmation de suppression. La destruction est vérifiée avant clôture de la campagne.

---

## 8. Compte rendu et livrables

### 8.1 Livrables prévus

| Livrable | Contenu | Destinataires |
|---|---|---|
| Journal d’activité | Séquences, horodatages, respect du périmètre, incidents | Cellule de pilotage |
| Matrice de détection | Résultats par hypothèse, latence, écarts | Cellule bleue et sponsors |
| Compte rendu final | Synthèse, enseignements, recommandations | Signataires et parties prenantes |
| Annexe D | Suivi des recommandations purple team | Cellule de pilotage |
| Annexe E | Registre des données collectées par erreur et destruction | Juridique / conformité |

### 8.2 Contenu interdit dans les livrables

- commandes, scripts, charges utiles et outils d’exécution ;
- jetons, secrets, mots de passe, clés API, JWT et valeurs dérivées ;
- URLs internes, noms de volume, comptes de service ou détails d’infrastructure interne ;
- données personnelles réelles ou données de production ;
- attribution d’un acteur réel non prévue dans le scénario générique.

### 8.3 Niveau de détail

Les livrables décrivent les techniques au niveau catégorie ATT&CK et les résultats au niveau fonctionnel. Le détail opérationnel reste dans les procédures internes de l’équipe rouge et n’est pas joint au dossier de gouvernance.

---

## 9. Conformité et référentiels

Le présent modèle s’appuie sur les référentiels suivants, à titre de cadre méthodologique et non de certification :

- NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment ;
- MITRE ATT&CK — cartographie des tactiques et techniques par catégorie ;
- MITRE Engage — planification des activités d’engagement adversaire ;
- ISO/IEC 27001:2022 §8.34 — protection des informations lors des tests de sécurité ;
- OWASP — guides de test applicatifs lorsque le périmètre inclut une application web de test.

La conformité juridique, la qualification des consentements et l’acceptabilité des risques doivent être validées par les autorités désignées avant signature.

---

## 10. Contrôle final avant utilisation

| Contrôle | État attendu |
|---|---|
| Statut | **BROUILLON — MODÈLE NON SIGNÉ** |
| Variable obligatoire | `{{DOMAINE}}` uniquement |
| Autres marqueurs | Valeurs génériques ou `[optionnel — à ajuster si besoin]` uniquement |
| Section 3 | Complétée, datée et signée par quatre autorités pour une campagne réelle |
| Périmètre IN/OUT | Vérifié et accepté |
| Conditions suspensives | Levées et documentées |
| Secrets et détails internes | Aucun |
| Commandes, charges utiles et plans d’exécution | Aucun |
| Données réelles | Aucune |
| Avenants | Signés si modification après approbation |

---

## Annexe A — Modèle de journal d’activité

| Date / heure UTC | Fuseau local | Séquence | Catégorie ATT&CK | Périmètre concerné | Résultat | Incident / remarque |
|---|---|---|---|---|---|---|
| [à compléter] | Europe/Paris | [à compléter] | [à compléter] | Périmètre IN uniquement | [à compléter] | [à compléter] |

Le journal ne contient aucune commande, charge utile, jeton, secret ou valeur dérivée.

## Annexe B — Matrice de détection et d’écarts

| Hypothèse | Technique | Détecté (O/N) | Latence | Source | Écart / action |
|---|---|---|---|---|---|
| [à compléter] | [à compléter] | O / N / Partiel / Non testé / N/A | [à compléter] | [à compléter] | [à compléter] |

Les lignes `Non testé` et `N/A` sont exclues du calcul du taux de détection.

## Annexe C — Qualification des événements

| Événement | Catégorie | Criticité | Source | Conclusion | Action |
|---|---|---|---|---|---|
| [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] |

## Annexe D — Registre de suivi des recommandations purple team

| Recommandation | Écart source | Priorité | Responsable | Échéance | Statut | Preuve de clôture |
|---|---|---|---|---|---|---|
| [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] |

Les recommandations sont décrites au niveau fonctionnel, sans commande, charge utile, secret ou détail d’implémentation sensible.

## Annexe E — Registre des données collectées par erreur et destruction

| Nature | Heure UTC | Motif | Constaté par | Confinement | Date de destruction | Mode de destruction | Confirmation |
|---|---|---|---|---|---|---|---|
| [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] | [à compléter] |

Aucune donnée collectée par erreur n’est conservée au-delà de la destruction confirmée.
