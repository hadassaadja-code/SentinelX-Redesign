// Rapport de sécurité par projet : recensement des vecteurs d'attaque, état de l'authentification / autorisation,
// chiffrement du trafic, et liste de toutes les possibilités d'attaque relevées, classées par priorité.
// Le rapport agrège les résultats déjà collectés par les audits (aucune requête vers les cibles).
import { prisma, asPlatform, safeJson } from './core.js'

export type VectorSection = 'ENCRYPTION' | 'AUTH' | 'SURFACE' | 'OTHER'
export type Vector = { key: string; label: string; section: VectorSection; description: string; attack: string; mitigation: string }

/** Taxonomie des vecteurs d'attaque couverts par la plateforme. */
export const VECTORS: Vector[] = [
  { key: 'TRANSPORT', label: 'Interception du trafic (HTTPS / TLS)', section: 'ENCRYPTION', description: 'Chiffrement absent, incomplet ou affaibli entre le client et le serveur.', attack: 'Écoute ou altération des échanges (attaque de l\'homme du milieu), rétrogradation vers HTTP, vol d\'identifiants et de sessions en transit.', mitigation: 'HTTPS sur tout le site, certificat valide, TLS 1.2 minimum et TLS 1.3 recommandé, HSTS avec une longue durée, aucune ressource chargée en clair.' },
  { key: 'AUTH', label: 'Authentification des utilisateurs', section: 'AUTH', description: 'Mécanismes d\'identification des utilisateurs et transmission des identifiants.', attack: 'Contournement de l\'authentification, identifiants transmis ou stockés sans protection, schémas d\'authentification faibles ou absents sur les API.', mitigation: 'Authentification appliquée côté serveur sur chaque opération, jetons à durée limitée, authentification multifacteur, politique de mots de passe, limitation des tentatives.' },
  { key: 'AUTHZ', label: 'Autorisation et contrôle d\'accès', section: 'AUTH', description: 'Vérification des droits avant l\'accès à une fonction ou à une donnée.', attack: 'Accès à des fonctions d\'administration ou à des données d\'autres utilisateurs sans les droits requis (opérations non protégées, identifiants d\'objets devinables, élévation de privilèges).', mitigation: 'Contrôle d\'accès centralisé et refusé par défaut, vérification de la propriété de chaque objet, séparation des rôles, journalisation des accès sensibles.' },
  { key: 'SESSION', label: 'Sessions et cookies', section: 'AUTH', description: 'Protection des jetons de session et des cookies.', attack: 'Vol ou fixation de session (cookie lisible par script, transmis en clair, sans SameSite), réutilisation d\'une session après déconnexion.', mitigation: 'Cookies Secure, HttpOnly et SameSite, préfixe __Host-, régénération de l\'identifiant à la connexion, expiration et révocation côté serveur.' },
  { key: 'CSRF', label: 'Requêtes forgées (CSRF)', section: 'AUTH', description: 'Protection des actions modifiantes contre les requêtes déclenchées depuis un site tiers.', attack: 'Un site malveillant fait exécuter une action (changement d\'e-mail, virement, suppression) avec la session de la victime.', mitigation: 'Jeton anti-CSRF sur chaque formulaire et requête modifiante, cookies SameSite, vérification de l\'origine.' },
  { key: 'INJECTION', label: 'Injection (XSS, SQL)', section: 'SURFACE', description: 'Données externes interprétées comme du code par le navigateur ou la base de données.', attack: 'Exécution de script dans le navigateur des utilisateurs (vol de session, défiguration), lecture ou modification de la base de données.', mitigation: 'Échappement contextuel à l\'affichage, requêtes paramétrées, validation des entrées, Content-Security-Policy stricte.' },
  { key: 'EXPOSURE', label: 'Exposition de fichiers et d\'informations', section: 'SURFACE', description: 'Fichiers, configurations, versions ou messages d\'erreur accessibles publiquement.', attack: 'Récupération de secrets (.env, sauvegardes, dépôts Git), reconnaissance des technologies et versions pour cibler des vulnérabilités connues.', mitigation: 'Retirer les fichiers sensibles de la racine web, masquer les versions, pages d\'erreur génériques, rotation des secrets exposés.' },
  { key: 'HARDENING', label: 'Durcissement du navigateur et du serveur', section: 'SURFACE', description: 'En-têtes de sécurité et configuration du serveur web.', attack: 'Clickjacking, détournement de type MIME, fuite d\'URL via le Referer, abus des méthodes HTTP, affaiblissement des autres protections.', mitigation: 'CSP, X-Frame-Options ou frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, désactivation de TRACE et des méthodes inutiles.' },
  { key: 'CORS', label: 'Partage inter-origines (CORS)', section: 'SURFACE', description: 'Politique d\'accès aux réponses depuis d\'autres origines.', attack: 'Un site tiers lit des réponses authentifiées depuis le navigateur de la victime.', mitigation: 'Liste blanche d\'origines, jamais d\'origine reflétée avec credentials.' },
  { key: 'REDIRECT', label: 'Redirections ouvertes et hameçonnage', section: 'SURFACE', description: 'Redirections vers des destinations contrôlées par un tiers.', attack: 'Liens d\'hameçonnage crédibles portant le domaine légitime, détournement d\'onglet.', mitigation: 'Liste blanche de destinations, chemins relatifs uniquement, rel="noopener" sur les liens externes.' },
  { key: 'SUPPLYCHAIN', label: 'Dépendances et scripts tiers', section: 'SURFACE', description: 'Bibliothèques obsolètes et ressources chargées depuis des domaines tiers.', attack: 'Exploitation de vulnérabilités publiées dans une bibliothèque, compromission d\'un CDN injectant du code dans la page.', mitigation: 'Mise à jour des dépendances, Subresource Integrity, hébergement local des scripts critiques.' },
  { key: 'DNS', label: 'Usurpation du domaine (DNS, e-mail)', section: 'SURFACE', description: 'Politiques SPF, DMARC et CAA du domaine.', attack: 'E-mails d\'hameçonnage envoyés au nom du domaine, émission de certificats par une autorité non autorisée.', mitigation: 'SPF strict, DMARC en quarantaine ou rejet, enregistrement CAA.' },
  { key: 'API', label: 'Sécurité de l\'API', section: 'SURFACE', description: 'Conception et exposition de l\'API (documentation, données renvoyées, erreurs).', attack: 'Cartographie de l\'API via la documentation publique, fuite de propriétés sensibles, affectation en masse de champs privilégiés.', mitigation: 'Documentation protégée en production, schémas de réponse filtrés, DTO d\'entrée stricts, erreurs structurées.' },
  { key: 'DOS', label: 'Disponibilité et épuisement de ressources', section: 'OTHER', description: 'Résistance à la charge et limitation de débit.', attack: 'Saturation du service par des rafales de requêtes, attaques par force brute facilitées par l\'absence de limitation.', mitigation: 'Limitation de débit par client, quotas, mise en cache, surveillance et plan de capacité.' },
  { key: 'GOVERNANCE', label: 'Gouvernance et signalement', section: 'OTHER', description: 'Processus de signalement des vulnérabilités.', attack: 'Vulnérabilités découvertes par des tiers sans canal de signalement, délais de correction allongés.', mitigation: 'Publier security.txt, définir un processus de réponse aux signalements.' },
]
const VEC = new Map(VECTORS.map((v) => [v.key, v]))

/** Rattache un constat à un vecteur d'attaque (catégorie, référence OWASP et CWE). */
export function classify(f: { category: string; cwe?: string; owasp?: string; module?: string; title?: string }): string | null {
  const c = (f.category || '').toUpperCase(), cwe = f.cwe || '', ow = f.owasp || ''
  if (c === 'ACCESSIBILITY' || c === 'QA' || c === 'SEO') return null // hors périmètre sécurité
  if (c === 'TRANSPORT' || c === 'TLS') return 'TRANSPORT'
  if (cwe === 'CWE-319') return 'TRANSPORT'
  if (c === 'AUTH') return 'AUTH'
  if (c === 'COOKIES') return 'SESSION'
  if (c === 'CSRF') return 'CSRF'
  if (c === 'INJECTION') return 'INJECTION'
  if (c === 'EXPOSURE' || c === 'DISCLOSURE') return 'EXPOSURE'
  if (c === 'CORS' || cwe === 'CWE-942') return 'CORS'
  if (c === 'REDIRECT' || c === 'CONTENT') return 'REDIRECT'
  if (c === 'SUPPLYCHAIN' || c === 'DEPENDENCIES') return 'SUPPLYCHAIN'
  if (c === 'DNS') return 'DNS'
  if (c === 'GOVERNANCE') return 'GOVERNANCE'
  if (c === 'HEADERS' || c === 'CONFIG') return 'HARDENING'
  if (c === 'PERFORMANCE' || c === 'LOAD') return 'DOS'
  if (c === 'API') {
    if (/^API1|^API5/.test(ow) || /CWE-285|CWE-639|CWE-862|CWE-863/.test(cwe)) return 'AUTHZ'
    if (/^API2/.test(ow) || /CWE-306|CWE-287|CWE-522|CWE-598/.test(cwe)) return cwe === 'CWE-306' && /autoris|protégée/i.test(f.title ?? '') ? 'AUTHZ' : 'AUTH'
    if (/^API4/.test(ow) || cwe === 'CWE-770') return 'DOS'
    if (cwe === 'CWE-209' || cwe === 'CWE-200') return 'EXPOSURE'
    if (cwe === 'CWE-16') return 'HARDENING'
    return 'API'
  }
  return 'HARDENING'
}

const SEV_PTS: Record<string, number> = { CRITICAL: 100, HIGH: 70, MEDIUM: 40, LOW: 15, INFO: 5 }
const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const CLOSED = ['FIXED', 'RETESTED', 'CLOSED', 'FALSE_POSITIVE']
const CRITICAL_VECTORS = new Set(['AUTH', 'AUTHZ', 'TRANSPORT', 'INJECTION', 'SESSION'])

/** Score de priorité (0-130) : gravité, exposition de l'environnement, confirmation, persistance et nature du vecteur. */
export function priorityOf(f: any, env: string, vector: string | null): number {
  let p = SEV_PTS[f.severity] ?? 0
  p += env === 'PRODUCTION' ? 10 : env === 'STAGING' ? 4 : 0
  if (f.status === 'CONFIRMED' || f.status === 'ASSIGNED' || f.status === 'IN_PROGRESS') p += 5
  p += Math.min(10, Math.max(0, (f.occurrences ?? 1) - 1) * 2)
  if (vector && CRITICAL_VECTORS.has(vector) && f.severity !== 'INFO') p += 5
  return p
}
export const priorityLevel = (p: number) => (p >= 90 ? 'P1' : p >= 60 ? 'P2' : p >= 30 ? 'P3' : 'P4')
export const PRIORITY_FR: Record<string, string> = { P1: 'Immédiat', P2: 'Court terme', P3: 'Planifié', P4: 'Amélioration' }

const parseCookie = (c: string) => {
  const name = c.split('=')[0].trim()
  return { name, secure: /;\s*secure/i.test(c), httpOnly: /;\s*httponly/i.test(c), sameSite: (/;\s*samesite=([a-z]+)/i.exec(c)?.[1] ?? '').toLowerCase() || null, session: /sess|sid|token|auth|jwt|remember/i.test(name) }
}

/** Construit le rapport JSON d'un projet (dans le contexte du locataire). */
export async function buildProjectReport(projectId: string, orgName: string) {
  const project = await prisma.project.findFirst({ where: { id: projectId }, include: { applications: { orderBy: { name: 'asc' } } } })
  if (!project) return null
  const ids = project.applications.map((a) => a.id)
  const [scans, findingsAll, incidents, users] = await Promise.all([
    prisma.scan.findMany({ where: { applicationId: { in: ids }, status: 'DONE', profile: { not: 'LOAD' } }, orderBy: { createdAt: 'desc' }, select: { id: true, applicationId: true, createdAt: true, score: true, modules: true, summary: true, requestsMade: true } }),
    prisma.finding.findMany({ where: { applicationId: { in: ids } }, orderBy: { createdAt: 'desc' } }),
    prisma.incident.findMany({ where: { applicationId: { in: ids } }, orderBy: { startedAt: 'desc' }, take: 50 }),
    project.techLeadId ? asPlatform(() => prisma.user.findMany({ where: { id: project.techLeadId! }, select: { id: true, name: true } })).catch(() => [] as any[]) : Promise.resolve([] as any[]),
  ])
  // Dernière campagne terminée par application, dernière occurrence de chaque constat (empreinte)
  const lastScan = new Map<string, any>()
  for (const s of scans) if (!lastScan.has(s.applicationId)) lastScan.set(s.applicationId, { ...s, summary: safeJson(s.summary, {}) })
  const seen = new Set<string>()
  const latest = findingsAll.filter((f) => {
    const k = `${f.applicationId}|${f.fingerprint}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
  const open = latest.filter((f) => !CLOSED.includes(f.status))
  const appById = new Map(project.applications.map((a) => [a.id, a]))

  // ----- Liste priorisée de toutes les possibilités d'attaque -----
  const prioritized = open
    .map((f) => {
      const vector = classify(f)
      if (!vector) return null
      const app = appById.get(f.applicationId)!
      const priority = priorityOf(f, app.environment, vector)
      return { id: f.id, priority, level: priorityLevel(priority), severity: f.severity, title: f.title, description: f.description, vector, vectorLabel: VEC.get(vector)!.label, application: app.name, applicationId: app.id, environment: app.environment, resource: f.resource, evidence: f.evidence, recommendation: f.recommendation, cwe: f.cwe, owasp: f.owasp, status: f.status, firstSeenAt: f.firstSeenAt, occurrences: f.occurrences, module: f.module }
    })
    .filter(Boolean)
    .sort((a: any, b: any) => b.priority - a.priority || SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity))
    .map((f: any, i: number) => ({ rank: i + 1, ...f }))

  // ----- Fiche par application : inventaire, authentification, chiffrement -----
  const applications = project.applications.map((a) => {
    const s = lastScan.get(a.id)
    const sum = s?.summary ?? {}
    const info = sum.security?.info ?? {}
    const surface = info.surface ?? null
    const apiInfo = sum.api?.info ?? null
    const mine = prioritized.filter((f: any) => f.applicationId === a.id)
    const by: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    mine.forEach((f: any) => by[f.severity]++)
    const has = (vec: string, re?: RegExp) => mine.some((f: any) => f.vector === vec && (!re || re.test(f.title)))
    const https = info.finalUrl ? info.finalUrl.startsWith('https:') : a.url.startsWith('https:')
    const hsts = surface?.hsts ?? null
    const cookies = (surface?.cookies ?? []) as Array<ReturnType<typeof parseCookie>>
    return {
      id: a.id, name: a.name, url: a.url, type: a.type, environment: a.environment, technologies: a.technologies,
      authorized: a.authorized, authorizedScopes: a.authorizedScopes, authorizationExpires: a.authorizationExpires, verifiedAt: a.verifiedAt, monitoring: a.monitoring, lastStatus: a.lastStatus,
      lastScan: s ? { id: s.id, date: s.createdAt, score: s.score, modules: s.modules, active: !!sum.active, requests: s.requestsMade } : null,
      open: mine.length, bySeverity: by, incidents: incidents.filter((i) => i.applicationId === a.id).length,
      surface: surface ? { ...surface, api: apiInfo } : apiInfo ? { api: apiInfo } : null,
      auth: {
        loginForm: surface?.auth?.loginForm ?? null, httpAuth: surface?.auth?.wwwAuthenticate ?? null, sso: surface?.auth?.sso ?? [], entryPoints: surface?.auth?.entryPoints ?? [],
        cookies, sessionCookies: cookies.filter((c) => c.session).length, weakCookies: cookies.filter((c) => !c.secure || !c.httpOnly || !c.sameSite).length,
        api: apiInfo ? { schemes: apiInfo.schemes ?? [], operations: apiInfo.operations ?? 0, secured: apiInfo.secured ?? 0, unsecured: Math.max(0, (apiInfo.operations ?? 0) - (apiInfo.secured ?? 0)) } : null,
        issues: { auth: has('AUTH'), authz: has('AUTHZ'), session: has('SESSION'), csrf: has('CSRF') },
      },
      encryption: {
        https, finalUrl: info.finalUrl ?? null, tls: info.tls ?? null, tlsError: info.tlsError ?? null, hsts,
        legacyTls: has('TRANSPORT', /TLS 1\.0|obsolète/i), weakCipher: has('TRANSPORT', /chiffrement faible/i), mixedContent: has('TRANSPORT', /mixte/i), httpNotRedirected: has('TRANSPORT', /non redirigé/i), certificateIssue: has('TRANSPORT', /Certificat/i), tls13: info.tls?.tls13 ?? null, alpn: info.tls?.alpn ?? null,
        caa: info.dns?.caa ?? null, dns: info.dns ?? null,
      },
    }
  })

  // ----- Recensement des vecteurs d'attaque -----
  const scanned = applications.filter((a) => a.lastScan)
  const vectors = VECTORS.map((v) => {
    const fs = prioritized.filter((f: any) => f.vector === v.key)
    const by: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    fs.forEach((f: any) => by[f.severity]++)
    const worst = SEV_ORDER.find((s) => by[s] > 0) ?? null
    const tested = scanned.length > 0 && (v.key !== 'INJECTION' && v.key !== 'CORS' && v.key !== 'REDIRECT' ? true : scanned.some((a) => a.lastScan!.active))
    const status = !tested ? 'UNTESTED' : fs.some((f: any) => f.severity !== 'INFO') ? 'EXPOSED' : fs.length ? 'NOTICE' : 'OK'
    return { ...v, status, findings: fs.length, bySeverity: by, worst, priority: fs.length ? Math.max(...fs.map((f: any) => f.priority)) : 0, applications: [...new Set(fs.map((f: any) => f.application))], top: fs.slice(0, 3).map((f: any) => ({ rank: f.rank, title: f.title, severity: f.severity, application: f.application })) }
  }).sort((a, b) => b.priority - a.priority || a.label.localeCompare(b.label))

  const byLevel: Record<string, number> = { P1: 0, P2: 0, P3: 0, P4: 0 }
  prioritized.forEach((f: any) => byLevel[f.level]++)
  return {
    generatedAt: new Date(), orgName,
    project: { id: project.id, name: project.name, description: project.description, techLead: users[0]?.name ?? null, archived: project.archived },
    coverage: { applications: applications.length, scanned: scanned.length, activeTested: scanned.filter((a) => a.lastScan!.active).length, authorized: applications.filter((a) => a.authorized).length, verified: applications.filter((a) => a.verifiedAt).length, unscanned: applications.filter((a) => !a.lastScan).map((a) => a.name) },
    totals: { open: prioritized.length, byLevel, bySeverity: prioritized.reduce((acc: any, f: any) => ((acc[f.severity] = (acc[f.severity] ?? 0) + 1), acc), { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }), closed: latest.length - open.length, incidents: incidents.length },
    vectors, applications, prioritized,
  }
}
