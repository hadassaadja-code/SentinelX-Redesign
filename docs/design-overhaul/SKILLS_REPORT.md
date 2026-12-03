# SentinelX — Rapport sur les skills (phase 3)

## Skills déjà disponibles dans l'environnement

- Skills intégrés de l'agent : `dataviz` (méthode de visualisation de données, validateur de palette), `artifact-design`, `artifact-diagramming`, `code-review`, `simplify`, `security-review`, `run`.
- Skills synchronisés du compte (`~/.claude/skills/synced/…`) : built-in-browser, chrome-browser, computer-use, deep-research, docs, docx, google-workspace, pdf, pptx, skill-creator, et des skills métier (carrousel, scripting, états financiers). Aucun skill de design frontend, d'animation ou de QA visuelle n'est installé.

## Dépôts candidats vérifiés

Vérification faite par lecture des pages GitHub, des README et des SKILL.md bruts (tous accessibles, aucun 404). Les dates de dernier commit ne sont pas affichées sur les pages lues ; aucune release publiée sur les cinq dépôts.

| Dépôt | Contenu | Licence | Installation proposée | Dépendances | Points d'attention |
|---|---|---|---|---|---|
| RitvikChunamari/rcs-frontend-skill | Workflow agent : direction visuelle (12 styles), implémentation, motion, 3D, accessibilité, QA ; 3 scripts Python (`inspect_project.py`, `design_consistency_audit.py`, `quality_gate.py`) | MIT | `npx skills add …` ou copie manuelle | Python 3.9+ | 1 étoile ; scripts non audités ; exécute du Python sur le projet |
| joneshong-skills/frontend-design | Adaptation du skill frontend-design d'Anthropic ; recherche de design system via scripts Python et bases CSV ; sous-agent `designer` | Ambiguë (MIT et Apache-2.0 trouvés) | `git clone` dans `~/.claude/skills` | Python à chemin codé en dur (`~/.local/bin/python3`), répertoire externe `~/.local/share/design-md` non fourni, outil `sandbox_execute` | 0 étoile ; dépendances absentes de l'installation ; écrit dans le dossier personnel |
| iart-ai/web-animation-skills | 9 skills (gsap-web, 60fps, page-transition, accessible-animation, micro-interaction, glassmorphism, svg, lottie, ascii) | MIT | `npx skills add …` ou marketplace plugin | GSAP (CDN), Lenis optionnel, Playwright pour captures | README promotionnel (liens UTM) ; scripts shell non audités |
| joepUI/motion-ref-skill | Référentiel de 119 effets de motion UI en 13 catégories (CSS/JS), SKILL.md en chinois | MIT | `npx skills add …` ou `git clone` | Aucune | Purement documentaire |
| albertirgi/replica | Clone d'interface depuis une URL/capture/vidéo et comparaison pixel/layout/motion (`replica.mjs capture / compare`) | MIT | `npx skills add …` puis `npm install` dans `~/.claude/skills/replica/scripts` | Node 20+, Playwright, ffmpeg optionnel | Pilote un navigateur sur toute URL, accepte un fichier de session (`--storage auth.json`), écrit `.replica/` dans le projet |
| CLI `skills` (npm) | Outil d'installation référencé par trois dépôts (vercel-labs/skills) | Non vérifiée | — | — | La page npm a répondu 403 : éditeur, version et date non vérifiables |

## Décisions

**Aucun skill tiers n'est installé.** Motifs :

1. **Sécurité** : l'installation via `npx skills add` exécute un CLI dont l'éditeur et la version n'ont pas pu être vérifiés (npm 403), et place du code non audité (scripts Python et shell, `replica.mjs` avec installation npm) dans la configuration personnelle de l'agent (`~/.claude/skills`). Les règles de la mission imposent de préserver la configuration de l'agent et d'éviter les dépendances inutiles.
2. **Compatibilité** : `frontend-design` exige un interpréteur Python à un chemin codé en dur, un répertoire de référence absent et un outil `sandbox_execute` indisponible ici ; `rcs-frontend-skill` et `replica` demandent Python ou une seconde installation de Playwright hors projet (le projet dispose déjà de Playwright dans `server/`).
3. **Valeur réelle** : la valeur de ces dépôts est documentaire (checklists, principes GSAP, catalogue d'effets, méthode de comparaison). Ces techniques sont connues et documentées officiellement (GSAP, MDN, WCAG 2.2) ; elles sont appliquées manuellement dans ce projet.

**Ce qui est utilisé à la place**

- Skill intégré `dataviz` pour les graphiques et tuiles de statistiques (méthode et validation de palette).
- Captures et comparaison visuelle avec le Playwright déjà installé dans `server/` (scripts temporaires `server/scripts/_*.cjs`, supprimés après usage) : captures « avant » et « après » aux sept largeurs, mesures de débordement, boutons sans nom, performance de chargement.
- Principes repris des skills lus, appliqués sans les installer : une seule direction visuelle assumée ; n'animer que `transform` et `opacity` ; nettoyage des observateurs ; durées 200–500 ms ; respect de `prefers-reduced-motion` ; vérification aux largeurs 360/390/768/1024/1280/1440/1920 ; ne signaler que les tests réellement exécutés.

## Instructions d'installation (si l'équipe souhaite les évaluer plus tard, hors de ce projet)

```bash
# Après vérification de l'éditeur du CLI sur npmjs.com et lecture des scripts :
npx skills add joepUI/motion-ref-skill          # documentaire, sans dépendance : le moins risqué
npx skills add iart-ai/web-animation-skills --skill gsap-web
npx skills add albertirgi/replica && npm install --prefix ~/.claude/skills/replica/scripts
```

Usage prévu si installés : `motion-ref` pour choisir un effet par scénario ; `gsap-web` si le projet adopte GSAP ; `replica` pour comparer une page redessinée à une référence (à n'utiliser que sur des URL que l'on contrôle, sans fichier de session).
