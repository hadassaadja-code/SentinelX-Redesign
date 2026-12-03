# SentinelX — Rapport final de la refonte design (phase 12)

Date : 20 novembre 2026. Rien n'a été commité ni déployé ; toutes les modifications sont dans l'arbre de travail.

## 1. Analyse initiale

Voir `PROJECT_AUDIT.md`. En résumé : application React 18 / Vite 6 / Fastify 5 / Prisma, un seul fichier CSS avec un système de jetons déjà cohérent (pilules, trois thèmes), mais une page d'accueil courte et peu démonstrative, une hiérarchie typographique faible, des formulaires sans validation inline, aucune animation structurante, un contraste insuffisant du texte tertiaire, un bundle JS unique de 364 Ko et une police chargée de façon bloquante.

## 2. Problèmes identifiés et traitement

| # | Problème | Traitement |
|---|---|---|
| 1 | Accueil sans parcours ni preuve produit | Sections ajoutées : chiffres factuels, « Comment ça marche » (4 étapes), « Ce que couvre un audit » (6 blocs), FAQ (5 questions), bande d'appel à l'action |
| 2 | Grille modules 4 + 2 | Grille fixe 3 × 2 (2 colonnes sur tablette, 1 sur mobile), anatomie uniforme avec liste de contrôles réels |
| 3 | Tableau de bord : valeurs « — » muettes | Compteurs animés, mention « après le premier audit » sur les scores absents, états vides avec bouton d'action |
| 5 | Formulaires sans validation inline | États `:user-invalid` (bordure, anneau, libellé en rouge, message « Vérifiez ce champ. »), aide sous le mot de passe à l'inscription, bouton occupé |
| 6 | Pages d'authentification nues | Mise en page à deux volets (≥ 961 px) avec volet de marque et trois arguments factuels, carte seule en dessous |
| 7 | Hiérarchie typographique | Jetons `--fs-*`, h1 en `clamp`, h2 17 px, surtitres (`.eyebrow`), titre de hero en échelle display |
| 8 | Espacements implicites | Jetons `--s1` à `--s9`, durées et courbes de mouvement |
| 11 | Menu mobile sans indice de défilement, barre latérale réduite sans infobulle | Dégradé de masque sur le menu, infobulles CSS (`data-tip`) sur la barre latérale réduite |
| 12 | Contraste `--faint` 2,9:1 | `#7a7f9f` en clair (≈ 4,6:1), ajusté en sombre et menthe |
| 15 | `prefers-reduced-motion` coupait tout | Réduction ciblée : révélations, hero, inclinaisons et transitions de page neutralisées ; spinner et progression conservés |
| 16 | Police bloquante | `preload` de la feuille de style (le remplacement `onload` a été écarté : bloqué par la CSP du serveur) |
| 17 | Bundle unique | Chargement différé par route (`React.lazy` + `Suspense`) : accueil 216 Ko au lieu de 364 Ko, 7 chunks |
| 4, 10, 18 | Bandeau e-mail, halos de fond, `backdrop-filter` | Conservés volontairement : le bandeau est un rappel fonctionnel ; les halos et le flou font partie de l'identité demandée par l'équipe (« sans toucher au fond ») |

## 3. Recherche visuelle

Voir `VISUAL_RESEARCH.md` : neuf produits du secteur lus (Checkly, Intruder, Detectify, Linear, Sentry, Snyk, Datadog, Vercel, Cloudflare) et deux galeries. Principes retenus : preuve produit en hero, parcours numéroté, anatomie de carte unique, chiffres factuels, FAQ sur l'autorisation, clôture par appel à l'action. Aucune palette, police, maquette ou statistique n'a été reprise.

## 4. Direction créative

Voir `CREATIVE_DIRECTION.md` : « instrument de précision ». Identité conservée (indigo → bleu, pilules, Plus Jakarta Sans, trois thèmes), hiérarchie renforcée, mouvement sobre qui révèle des données, pas de 3D.

## 5. Skills installés

Aucun (voir `SKILLS_REPORT.md`) : les cinq dépôts candidats existent (licences MIT, une ambiguë), mais leur installation exécute un CLI non vérifiable et du code non audité dans la configuration de l'agent. Leurs principes ont été appliqués manuellement ; les captures et comparaisons ont été faites avec le Playwright déjà présent dans `server/`.

## 6. Nouvelles dépendances

Aucune. Le système de mouvement (`web/src/motion.tsx`) repose sur CSS, `IntersectionObserver`, `requestAnimationFrame` et quelques hooks React.

## 7. Pages redessinées

- **Accueil** (`web/src/Public.tsx`) : hero avec entrée chorégraphiée (surtitre, titre, paragraphe, boutons, carte de rapport avec score qui compte et barres qui se remplissent), bande de chiffres, étapes, modules, périmètre, FAQ, appel à l'action, barre de progression de lecture. En-tête et pied de page inchangés.
- **Connexion / Inscription** : cadre à deux volets, mêmes logiques (2FA, liens de démonstration).
- **Tableau de bord** (`web/src/Workspace.tsx`) : compteurs animés, états vides avec action.
- **Toutes les pages de l'espace** : transition d'entrée à chaque changement de route, en-têtes de tableaux collants, ombres de défilement horizontal, infobulles de la barre latérale réduite.

## 8. Composants améliorés

`Empty` (prop `action`), tuiles `.stat`, boutons (retour au clic), champs (validation inline), tableaux (`.tablewrap`), navigation latérale, onglets et cartes inchangés dans leur API.

## 9. Animations implémentées

Entrée du hero (6 éléments en cascade, 80 ms), remplissage des barres, compteurs (score, chiffres clés, tuiles), révélations au défilement (30 éléments sur l'accueil, cascade par `--i`), inclinaison 3D légère des cartes modules avec halo suivant le pointeur (≤ 6°, désactivée au toucher), ouverture de FAQ (rotation de l'icône), transition de page (fondu + 8 px), barre de progression de lecture, infobulles. Toutes limitées à `transform` et `opacity`, nettoyage des observateurs et des `requestAnimationFrame` à la destruction.

## 10. Nouvelles interactions

FAQ repliable (`<details>`, accessible au clavier), bouton « Comment ça marche » qui ancre vers les étapes, bande d'appel à l'action adaptée à l'état connecté, états vides actionnables.

## 11. Responsive

Grilles : chiffres 4 → 2 → 1, étapes 4 → 2 → 1, modules et périmètre 3 → 2 → 1, authentification 2 volets → 1. Vérifié à 360, 390, 768, 1024, 1280, 1440 et 1920 px sur 15 pages (105 captures « après ») : **aucun débordement horizontal**.

## 12. Accessibilité

Contraste du texte tertiaire corrigé ; `:focus-visible` conservé ; 0 bouton sans nom accessible sur 105 captures ; FAQ et infobulles utilisables au clavier (`:focus-visible` déclenche l'infobulle) ; `prefers-reduced-motion` vérifié dans un contexte navigateur dédié : 0 élément masqué, hero affiché immédiatement ; aucune fonction accessible uniquement au survol (l'inclinaison est décorative).

## 13. Mesures de performance (serveur local, 1440 px)

| Mesure | Avant | Après |
|---|---|---|
| JS chargé sur l'accueil | 364 Ko (1 chunk) | 216 Ko (chunk principal) + 6 chunks différés (4,5 à 51 Ko) |
| CSS | 36 Ko | 43 Ko |
| DOMContentLoaded / load | 30 / 32 ms | 27 / 29 ms |
| Ressources de la page d'accueil | 4 | 4 |

## 14–15. Tests exécutés et résultats

| Test | Résultat |
|---|---|
| `tsc --noEmit` (web) | 0 erreur |
| `tsc --noEmit` (server) | 0 erreur |
| `vite build` | succès, 7 chunks |
| Vitest `unit.test.ts` + `isolation.test.ts` | 19 / 19 réussis |
| Vitest `api.test.ts` (serveur démarré) | 10 / 10 réussis |
| Captures Playwright 15 pages × 7 largeurs | 0 débordement, 0 erreur de page, 0 erreur console |
| États d'interaction (survol module, FAQ, formulaire invalide, menu mobile, infobulle, thèmes sombre et menthe, mouvement réduit) | capturés dans `screenshots/after/state-*.png` |

Les comptes créés par les tests d'intégration et les captures ont été supprimés ; la base ne contient que les données de l'utilisateur.

## 16. Captures avant / après

- `screenshots/before/<page>-<largeur>.png` et `metrics.json`
- `screenshots/after/<page>-<largeur>.png`, `metrics.json`, `state-*.png`

## 17 bis. Complément : espace connecté et animations (même jour)

À la demande de l'équipe, une seconde passe a porté sur l'après-connexion :

- **Tableau de bord** : accueil personnalisé (« Bonjour / Bonsoir, prénom », date du jour, organisation et formule, phrase de situation calculée à partir des données : aucun audit, constats critiques ou élevés à corriger, constats ouverts sans urgence, ou tout à jour) avec actions contextuelles (ajouter une application, voir les constats, lancer un audit).
- **Barre haute** : état compact avec ombre renforcée une fois la page défilée. **Bandeau e-mail** allégé (icône, phrase explicative, bouton secondaire).
- **Navigation latérale** : apparition en cascade, indicateur actif animé, pictogramme qui réagit au survol et à l'activation, pastille de notifications qui « pop ».
- **Contenu** : entrée en cascade des cartes, tuiles, lignes de tableau, constats et étapes « Premiers pas » à chaque affichage (délais par position, 40 à 60 ms) ; anneaux de score qui se remplissent (`@property --v`) ; barres de progression qui s'étendent ; icônes de tuiles réactives au survol ; pictogramme des états vides en flottement lent ; onglets et toasts avec retour tactile.
- **Mouvement réduit** : toutes ces animations sont désactivées sous `prefers-reduced-motion` (vérifié : 0 élément masqué après connexion dans un contexte à mouvement réduit).
- **Vérifications** : TypeScript 0 erreur, build réussi, captures `screenshots/after/ws-*.png` (tableau de bord 1440 et 390 px, projets, audits, paramètres, rapport de projet 1024 px, barre haute défilée), 0 débordement, 0 erreur de page ni de console. Compte temporaire supprimé.

## 17. Problèmes restants et suites possibles

- Le bandeau « e-mail non confirmé », les halos de fond et le flou des barres collantes ont été conservés à la demande de l'équipe ; ils restent les premiers candidats si l'on veut alléger davantage.
- La police reste servie par Google Fonts (dépendance externe) ; une police locale auto-hébergée serait préférable en production.
- Les références visuelles n'ont pu être lues qu'en texte : une revue en navigateur des sites listés dans `VISUAL_RESEARCH.md` compléterait l'analyse des mouvements.
- Les coordonnées du pied de page (`web/src/Footer.tsx`, objet `CONTACT`) sont encore des valeurs de remplacement.
- Pas de tests automatisés côté frontend (aucun n'existait) ; les vérifications visuelles reposent sur les captures Playwright.
