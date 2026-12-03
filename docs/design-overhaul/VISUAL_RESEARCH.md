# SentinelX — Recherche visuelle et analyse concurrentielle (phase 2)

Méthode : lecture (par agent de récupération) des pages d'accueil de neuf produits du même secteur (sécurité applicative, outillage développeur, monitoring) et des galeries Awwwards (catégorie cyber-sécurité) et SiteInspire. Limite importante : les pages ont été lues sous forme de texte/HTML, pas rendues dans un navigateur ; les palettes, polices et animations ne sont donc pas vérifiables à partir de ces lectures et aucune couleur ni police n'est reprise d'une référence. godly.website redirige vers un autre hôte et n'a pas été consulté.

## Références analysées

### 1. Checkly (checklyhq.com) — monitoring synthétique
- **Efficace** : le hero montre le vrai produit (terminal avec une commande copiable, maquette de tableau de bord avec compteurs « Passing / Degraded / Failing » et table Nom / Derniers résultats / P95). Un parcours numéroté « Create → Investigate → Communicate → Resolve » avec chiffres associés. Une chronologie d'embarquement (« Jour 1 → En continu »).
- **Principes réutilisables** : la preuve produit comme illustration de hero ; chaque entrée de menu porte une ligne de description ; parcours en étapes numérotées ; cartes à anatomie uniforme.
- **Interactions** : onglets, sélecteur d'étape, carrousel de citations, commande à copier.
- **Animations à étudier** : invite de saisie en boucle dans la maquette (déduit du texte), défilement de logos.
- **À ne pas copier** : exemples de code, noms de produits tiers dans la maquette, badges.

### 2. Intruder (intruder.io) — gestion de l'exposition
- **Efficace** : captures d'écran du produit immédiatement sous l'appel à l'action ; grille de quatorze cas d'usage avec une seule anatomie de carte (icône, titre, sous-titre de deux mots) ; pied de page organisé par métier avec une colonne « comparaisons ».
- **Principes** : anatomie de carte unique ; bloc « implémentation en une journée » en trois étapes ; pied de page structuré.
- **Interactions** : cartes de cas d'usage cliquables, rotation de témoignages.
- **Animations** : défilement de logos (déduit).
- **À ne pas copier** : notes G2/Gartner, mur de logos, noms de produits.

### 3. Detectify (detectify.com) — sécurité applicative
- **Efficace** : maquette « registre de sécurité » (lignes de type « Reflected XSS in /search · Open ») qui montre la sortie du produit ; cinq blocs de fonctionnalités numérotés 01–05 ; FAQ numérotée en bas de page ; bascule d'audience (« agents IA / équipes sécurité »).
- **Principes** : montrer les constats tels qu'ils apparaissent dans le produit ; numérotation ; FAQ sur les questions sensibles.
- **Interactions** : bascule d'audience, FAQ repliable, cartes d'études de cas.
- **À ne pas copier** : jeu d'icônes « autocollants », nom et visuel du registre, statistiques.

### 4. Linear (linear.app) — outil produit
- **Efficace** : l'interface du produit sert d'illustration ; textes courts ; repères « Fig 0.1 / 0.2 / 0.3 » ; cartes de changelog datées.
- **Principes** : une maquette d'interface par fonctionnalité, légendée ; sobriété du texte.
- **Interactions** : liens « Learn more », changelog.
- **À ne pas copier** : les maquettes elles-mêmes, le dispositif « Fig » comme signature, les noms de clients.

### 5. Sentry (sentry.io/welcome)
- **Efficace** : preuve par le code (« monitor in five lines »), bénéfices en titres courts, bande de conformité (RGPD, SOC 2, ISO 27001) comme signal de confiance.
- **Principes** : énoncés de bénéfice brefs ; signaux de confiance factuels (uniquement ceux que l'on possède).
- **À ne pas copier** : illustration cartoon, noms de produits.

### 6. Snyk (snyk.io)
- **Efficace** : bande de six chiffres en gras avec légende courte sous le hero ; copie orientée problème ; triple appel à l'action final (essayer / voir / contacter).
- **Principes** : chiffre + légende ; clôture en trois actions.
- **À ne pas copier** : chiffres et logos (SentinelX n'a pas de statistiques clients ; on n'en inventera pas).

### 7. Datadog (datadoghq.com)
- **Efficace** : cartes produit image + une ligne + lien ; hero court malgré l'étendue de l'offre.
- **Principes** : grille de cartes avec vignettes d'écran.
- **À ne pas copier** : méga-menu de plusieurs dizaines de liens (hors d'échelle pour SentinelX), badges analystes.

### 8. Vercel (vercel.com) et 9. Cloudflare (cloudflare.com)
- Lues en variante texte « pour agents » : seule la structure est exploitable (métrique client + liste de fonctionnalités chez Vercel ; taxonomie produit groupée chez Cloudflare). Rien de visuel n'est repris.

### Galeries
- **Awwwards, catégorie cyber-sécurité** : 22 sites listés (Orchid Security, Prime Security, Symbiotic Security, SOCRadar, GitHub Advanced Security, Banyan, SAFE Security, Fidus, Avante…) ; la liste n'inclut pas de description et les sites n'ont pas été visités individuellement.
- **SiteInspire** : le filtre de catégorie n'agit pas sur la liste ; aucun site sécurité identifié sur la première page.
- **Dribbble / Behance** : non consultés (contenu principalement authentifié ou non lisible par récupération automatique). Les tendances que nous appliquons (anatomie de carte uniforme, preuve produit, étapes numérotées, motion sobre) sont déjà confirmées par les neuf sites produits ci-dessus.

## Enseignements retenus pour SentinelX

1. **La preuve produit vaut mieux que l'illustration** : le hero doit montrer un rapport et des constats tels qu'ils apparaissent réellement dans SentinelX (gravités, preuves, score), animés avec retenue.
2. **Expliquer le parcours** : une section en quatre étapes numérotées (déclarer l'application → autoriser l'audit → auditer → corriger et surveiller) répond à la question « comment ça marche ? » que la page actuelle laisse sans réponse.
3. **Une seule anatomie de carte** pour les modules : icône, titre, texte, liste courte de contrôles réels (issus du README), interaction uniforme.
4. **Numérotation et chiffres factuels** : nombre de contrôles, de formats de rapport, de navigateurs, de rôles… uniquement ce que le produit fait réellement. Aucune statistique client, aucun logo, aucun témoignage.
5. **FAQ sur l'autorisation** : la règle « aucun audit sans autorisation explicite » est une force à expliquer plutôt qu'une contrainte à cacher.
6. **Clôture** : bande d'appel à l'action (créer un compte / voir les modules / contacter) avant le pied de page.
7. **Motion** : entrée du hero, révélations au défilement, compteurs, transitions de route ; pas de 3D ni de WebGL (aucune référence du secteur n'en dépend et le produit est un outil de travail).
8. **À proscrire** : copie de palette, de police, de maquette ou d'icônes d'une référence ; méga-menu ; mascottes ; statistiques inventées.
