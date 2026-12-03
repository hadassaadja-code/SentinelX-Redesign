# SentinelX — Audit du projet (phase 1)

Date : 20 novembre 2026. Aucune modification n'a été faite pendant cette phase. Captures : `screenshots/before/` (15 pages × 7 largeurs = 105 fichiers, `metrics.json` pour les mesures).

## 1. Vue d'ensemble

SentinelX est une plateforme SaaS multi-tenant d'audit de sites et d'API : qualité (QA), cybersécurité, sécurité des API, performance et tests de charge, monitoring de disponibilité, rapports (PDF, JSON, CSV, SARIF, rapport de sécurité par projet), suivi des vulnérabilités, abonnement à trois formules, super-administration. Langue : français. Public : équipes techniques et responsables d'applications (PME, agences, DSI). Le cahier des charges et le dossier théorique sont à la racine du dépôt.

## 2. Pile technique

| Couche | Technologie |
|---|---|
| Frontend | React 18.3, React Router 6.28, Vite 6, TypeScript 5.6, CSS « vanilla » (un seul fichier `styles.css`, 502 lignes), `qrcode` pour la 2FA |
| Backend | Node 20+, Fastify 5, Prisma 6 (SQLite en dev, PostgreSQL en prod), BullMQ/Redis optionnels, Playwright, axe-core, pdfkit, undici, Stripe, nodemailer |
| Tests | Vitest (`server/test/unit.test.ts`, `isolation.test.ts`, `api.test.ts`), `npm run typecheck` |
| Déploiement | Dockerfile, docker-compose (Postgres, Redis, API, worker, Nginx) |

Aucune bibliothèque d'animation, de 3D ni d'icônes n'est installée. Le bundle actuel : 364 Ko de JS (110 Ko gzip, un seul chunk), 36 Ko de CSS.

## 3. Architecture

- `server/src/index.ts` sert l'API sous `/api` et le dossier `web/dist` (SPA). Isolation multi-tenant imposée au niveau de l'ORM (`db.ts`). Permissions centralisées (`core.ts`, 4 rôles).
- Moteurs : `scanners/{qa,security,api,perf,browser}.ts`, orchestrés par `engine.ts`, file `queue.ts`, monitoring `monitor.ts`, rapports `report.ts`, vecteurs d'attaque `vectors.ts`.
- Données (Prisma) : User, Session, Token, Organization, OrganizationMember, Project, Application, Scan, Finding, FindingComment, TestResult, PerformanceMetric, MonitorCheck, Incident, Notification, Report, Payment, UsageRecord, AuditLog, PlatformSetting, EmailOutbox.
- Authentification : cookie JWT `sx_session` HttpOnly SameSite=Strict, en-tête `x-requested-with` obligatoire (CSRF), 2FA TOTP, blocage après 5 échecs, vérification d'e-mail optionnelle. Autorisation : matrice rôle → permission, vérifiée côté serveur et exposée au frontend (`me.permissions`).

## 4. Pages et composants

Routage (`web/src/main.tsx`) :

| Zone | Pages |
|---|---|
| Public | `/` (Landing), `/login`, `/register`, `/forgot-password`, `/reset-password`, `/verify-email`, `/invite`, `/no-organization` |
| Espace (Shell) | `/app` (Dashboard), `/app/projects`, `/app/projects/:id/report`, `/app/scans`, `/app/scans/:id`, `/app/findings`, `/app/monitoring`, `/app/reports`, `/app/notifications`, `/app/members`, `/app/billing`, `/app/settings` |
| Plateforme | `/admin` (SuperAdmin, mise en page propre) |

Composants partagés (`ui.tsx`) : Icon (33 pictogrammes SVG trait 24×24 codés à la main), Brand, ToastProvider, AuthProvider, useLoad/useAction, useTheme (clair / sombre / menthe), Err/Ok/Sev/Empty/Loading/Skeleton/Score/PageHead/Tabs/Modal/CopyBtn/DevLinks, Shell (barre latérale + barre haute). Graphiques maison en SVG (`charts.tsx` : LineChart, BarChart, HBars, Donut, Sparkline). Pieds de page (`Footer.tsx`).

## 5. Identité visuelle actuelle

- Palette : fond `#f4f5fb`, panneaux blancs, texte `#14172b`, accent indigo `#5b4bdb` avec dégradé indigo → bleu `#2f6bff`, sémantique (danger, ok, warn, 5 gravités). Thème sombre et thème menthe (accent bleu électrique `#0a5cff`) définis par jetons sur `:root`.
- Typographie : Plus Jakarta Sans (Google Fonts, 400–800), corps 14,5 px, h1 30 px (hero `clamp(34px, 4.6vw, 56px)`), h2 16 px, h3 14 px. Pas d'échelle typographique formalisée ni de police d'accompagnement.
- Formes : rayons 14 / 18 / 26 px et pilules partout (boutons, champs, onglets, navigation), barre latérale et barre haute flottantes, ombres douces, halos radiaux fixes en fond de page.
- Pictogrammes : jeu minimal et cohérent, mais limité (pas de « rafraîchir », « cadenas », « clé », « flèche »).
- Ressources : favicon SVG, icônes PWA, aucune image, illustration ni vidéo. Le hero utilise une carte « exemple de rapport » dessinée en HTML.

## 6. Interactions et animations existantes

- Transitions CSS courtes (fond, couleur, bordure) sur boutons, liens, onglets ; légère élévation au survol des cartes modules et des boutons.
- Animations : `fade` (overlay), `pop` (modale), `slide` (toast), `shimmer` (squelettes), `sp` (spinner). Pas d'entrée de page, pas d'animation au défilement, pas de compteur, pas de transition entre routes.
- Recherche de l'accueil repliée en bouton qui s'étend au focus ; menu mobile en tiroir.
- `prefers-reduced-motion` : toutes les transitions et animations sont coupées globalement (`* { transition: none; animation: none }`).

## 7. Problèmes relevés

### Expérience utilisateur
1. **Page d'accueil courte et peu démonstrative** : un hero, six cartes modules, un pied de page. Rien n'explique le parcours (déclarer, autoriser, auditer, corriger), aucune preuve produit au-delà d'une carte statique, pas de section de clôture avec appel à l'action, pas de FAQ sur les règles d'autorisation (pourtant au cœur du produit).
2. **Grille des modules déséquilibrée** : 4 + 2 cartes en 1440 px (deux cartes orphelines sur la seconde ligne).
3. **Tableau de bord monotone** : dix tuiles identiques sur deux lignes ; les valeurs absentes sont affichées « — » sans explication ; l'état vide domine la première visite (ce qui est normal) mais rien ne guide visuellement vers l'action suivante au-delà de la liste « Premiers pas ».
4. **Bandeau e-mail non confirmé** très présent en haut de chaque page (fond ambre pleine largeur).
5. **Formulaires** : validation uniquement native du navigateur, erreurs affichées dans un bloc générique au-dessus du formulaire, aucune indication inline par champ, pas de retour de succès autre qu'un toast.
6. **Pages d'authentification** nues (carte centrée sur fond vide), sans rappel de la proposition de valeur ni repère de confiance.

### Design
7. Pas d'échelle typographique : h2 à 16 px et h3 à 14 px rendent la hiérarchie faible dans les cartes denses (détail d'audit, rapport de projet).
8. Jetons d'espacement implicites (valeurs en dur : 10, 12, 14, 16, 18, 24 px) : rythme vertical irrégulier entre sections.
9. Icône de marque générique (bouclier) ; l'identité repose uniquement sur le dégradé indigo → bleu et les pilules, proches des gabarits SaaS courants.
10. Halos radiaux fixes en fond (`body::before`) : décoratifs, sans lien avec le contenu, coûteux en repeint sur certains navigateurs.

### Responsive
11. Aucun débordement horizontal mesuré sur les 105 captures (bon point). Points faibles : le menu de l'accueil défile horizontalement sur mobile sans indice visuel (le dernier libellé est tronqué « Monitorin »), les tableaux à cinq colonnes défilent dans leur carte sans ombre d'indication, la barre latérale réduite (72 px entre 821 et 1100 px) n'affiche que des pictogrammes sans infobulle visible (attribut `title` seulement).

### Accessibilité
12. Contraste : `--faint` `#9196b8` sur blanc ≈ 2,9:1 (étiquettes de groupe de navigation, espaces réservés, textes tertiaires) — sous le seuil AA 4,5:1. `--muted` `#61668a` ≈ 5,6:1, conforme.
13. Le bouton « thème » est masqué sous 480 px (reste accessible dans le tiroir et dans Paramètres).
14. Bons points : `:focus-visible` global, `aria-label` sur tous les boutons icône (0 bouton sans nom sur 105 captures), `role="search"`, `aria-label` sur la navigation, `lang="fr"`, images sans attribut alt : 0.
15. `prefers-reduced-motion` coupe tout, y compris les retours utiles (progression, spinner) : à remplacer par une réduction ciblée.

### Performance
16. Police chargée depuis Google Fonts (feuille de style bloquante + 2 requêtes externes) ; pas de `font-display` contrôlé côté projet ni de police locale.
17. Un seul chunk JS (364 Ko) : la super-administration, les graphiques et les pages d'audit sont chargés même pour la page d'accueil.
18. `backdrop-filter: blur(14px)` sur deux barres collantes et halos fixes : coût de composition au défilement sur machines modestes.
19. Mesures locales (landing, 1440 px) : DOMContentLoaded 30 ms, load 32 ms, 4 ressources (serveur local, hors réseau). Aucune image à optimiser.

## 8. Améliorations recommandées (priorisées)

1. Formaliser les jetons : échelle typographique (display, h1–h3, corps, petit), espacements (4 → 64 px), conteneurs, rayons, ombres, durées et courbes d'animation ; corriger le contraste de `--faint`.
2. Refondre la page d'accueil : hero avec entrée chorégraphiée et preuve produit animée, section « Comment ça marche » en 4 étapes numérotées, grille modules 3 × 2 avec anatomie uniforme et interaction au survol, section « Ce que couvre un audit » (faits du README), FAQ sur les autorisations, bande d'appel à l'action finale, indicateur de progression de lecture.
3. Système d'animation sobre : entrées de page, révélations au défilement, compteurs, transitions de route, états de boutons, le tout désactivable par `prefers-reduced-motion` de façon ciblée.
4. Espace de travail : transition entre pages, tuiles de statistiques avec compteur et icône, états vides plus guidants, en-têtes de tableaux collants, infobulles sur la barre latérale réduite, indice de défilement sur les tableaux et menus horizontaux.
5. Formulaires : états invalides inline (`:user-invalid`), message par champ, retour de succès, bouton occupé cohérent.
6. Pages d'authentification : mise en page à deux volets sur grand écran (rappel de la proposition de valeur), entrée animée.
7. Performance : police locale (ou `preload` + `font-display: swap`), découpage du bundle par route (super-administration, graphiques), remplacement des halos fixes par un fond statique léger.
8. Non-régression : vérification TypeScript, build, tests Vitest, captures « après » aux sept largeurs, comparaison avant/après.
