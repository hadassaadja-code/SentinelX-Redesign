# SentinelX — Direction créative (phase 4)

## Positionnement

SentinelX est un outil de travail pour équipes techniques : il doit inspirer **rigueur, lisibilité et confiance**. La direction retenue est « **instrument de précision** » : interface claire sur fond clair par défaut (le thème sombre et le thème menthe restent disponibles et sont traités avec les mêmes jetons), formes arrondies en pilule déjà propres au produit, accent indigo → bleu électrique conservé (demande explicite de l'équipe : ne pas changer les couleurs initiales), et une **preuve produit** omniprésente : des constats, des scores et des mesures réels plutôt que des illustrations.

Ce qui distingue SentinelX : la **gravité colorée** (critique → info) comme signature chromatique secondaire, la **pilule** comme forme de base, la typographie Plus Jakarta Sans en graisses fortes et resserrées pour les titres, et un **mouvement discret qui révèle des données** (compteurs, barres qui se remplissent, lignes qui se tracent).

Ce que l'on évite : dégradés décoratifs superflus (le dégradé reste réservé à l'accent : bouton principal, logo, barre de progression), verre dépoli généralisé (limité aux deux barres collantes), éléments décoratifs sans fonction, 3D et WebGL (aucun besoin), mascottes, statistiques ou logos inventés.

## 1. Couleurs (jetons existants, complétés)

- Base : inchangée (`--bg`, `--panel`, `--panel2/3`, `--line/2`, `--text`, `--muted`).
- Correction : `--faint` passe de `#9196b8` à `#7a7f9f` en thème clair (contraste ≈ 4,6:1 sur blanc) ; équivalents ajustés en sombre et menthe.
- Accent : `--accent #5b4bdb`, `--accent2 #2f6bff`, dégradé conservé. Menthe : bleu électrique `#0a5cff` + `#22c3a6`.
- Sémantique et gravités : inchangées (crit `#e5484d`, high `#f2711c`, med `#d99a06`, low `#3b82f6`, info).
- Nouveaux jetons d'usage : `--ring` (anneau de focus), `--panel-hover`, `--line-strong`.

## 2. Typographie

Famille : Plus Jakarta Sans (conservée), chargée avec `preload` et `font-display: swap` ; secours système. Échelle (jetons `--fs-*`) :

| Jeton | Taille | Usage |
|---|---|---|
| display | clamp(38px, 5vw, 64px), 800, -0.035em, 1.04 | titre du hero |
| h1 | clamp(26px, 2.6vw, 34px), 800, -0.03em | titre de page |
| h2 | 20px, 700, -0.02em | titre de section d'accueil 28–36 px ; titre de carte 17 px |
| h3 | 15px, 700 | sous-titres |
| body | 14.5px / 1.55 | texte |
| small | 12.5px | métadonnées |
| eyebrow | 11.5px, 700, 0.08em, majuscules | surtitres, groupes de navigation |
| mono | 12.5px | preuves, URL, codes |

## 3. Espacement et grille

- Échelle : `--s1 4px`, `--s2 8px`, `--s3 12px`, `--s4 16px`, `--s5 24px`, `--s6 32px`, `--s7 48px`, `--s8 64px`, `--s9 96px`.
- Conteneurs : accueil 1180 px (contenu) / 1360 px (en-tête), espace de travail 1400 px, pages d'authentification 440 px (carte) ou 960 px (deux volets).
- Grilles : `auto-fit` avec minimums 170 / 260 / 340 px ; modules 3 × 2 sur grand écran, 2 colonnes sur tablette, 1 sur mobile.

## 4. Formes, ombres, états

- Rayons : 14 / 18 / 26 / 28 px et pilule (inchangés).
- Ombres : `--shadow` (repos), `--shadow-lg` (survol, modales), `--shadow-glow` (bouton principal).
- Boutons : principal (dégradé), secondaire (`ghost`), danger, `sm/lg`, état `busy` ; retour au clic par `scale(0.98)`, élévation au survol réservée au principal.
- Cartes : repos plat, survol léger (+ombre, −2 px) uniquement pour les cartes cliquables ; cartes modules avec inclinaison 3D subtile suivant le pointeur (CSS `perspective`, ≤ 6°), désactivée au toucher et en mouvement réduit.
- Champs : pilule, anneau de focus 4 px, états `:user-invalid` (bordure danger + message) et `:user-valid` discret.
- Navigation : élément actif en pilule accentuée, indicateur de section, infobulles CSS sur la barre réduite.

## 5. Principes de mouvement

- Durées : 160 ms (micro), 240 ms (composants), 420–600 ms (entrées de section), courbes `cubic-bezier(.2,.8,.2,1)` (sortie douce) et `cubic-bezier(.3,0,.2,1)`.
- Propriétés animées : `transform` et `opacity` uniquement ; pas de décalage de mise en page.
- Chorégraphie du hero : surtitre → titre (mots en cascade) → paragraphe → boutons → carte de preuve (score qui compte, barres qui se remplissent, lignes de constats qui glissent), décalage 60–80 ms.
- Révélation au défilement : `IntersectionObserver`, une seule fois, seuil 15 %, cascade par `--i`.
- Transition de route : fondu + translation 8 px du contenu principal.
- Compteurs : interpolation `requestAnimationFrame` 700 ms sur les tuiles de statistiques.
- Indicateur de progression de lecture sur l'accueil (barre 3 px en haut, `transform: scaleX`).
- `prefers-reduced-motion: reduce` : révélations et entrées affichées immédiatement, inclinaisons et parallaxes coupées, spinner et progression conservés.
- Technologie : CSS + petits hooks React (`useReveal`, `useCountUp`, `useTilt`), **sans dépendance supplémentaire** : les besoins (entrées, révélations, compteurs, inclinaison) ne justifient ni GSAP (~70 Ko) ni Framer Motion ; cette décision pourra être revue si des timelines complexes apparaissent.

## 6. Composition des pages

- **Accueil** : en-tête (inchangé) → hero deux colonnes avec carte de preuve → bande de chiffres factuels (contrôles, formats, navigateurs, rôles) → « Comment ça marche » en 4 étapes → modules 3 × 2 → « Ce que couvre un audit » (listes issues du README) → FAQ autorisation → bande d'appel à l'action → pied de page (inchangé).
- **Authentification** : deux volets ≥ 960 px (gauche : marque + 3 arguments factuels ; droite : formulaire), carte seule en dessous.
- **Espace** : barre latérale et haute conservées, transition de page, tuiles avec compteur, tableaux avec en-tête collant et ombre de défilement, états vides avec action.
- **Pied de page** : conservé (déjà refait), espacement aligné sur l'échelle.
