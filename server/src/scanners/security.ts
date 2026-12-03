// Moteur de cybersécurité (section 6). Contrôles passifs par défaut ; contrôles actifs non destructifs
// (réflexion, redirection ouverte, signatures d'erreur SQL, CORS, méthodes) uniquement si l'autorisation
// "ACTIVE" a été déclarée sur la cible (section 14.4). Aucune charge utile destructrice n'est envoyée.
import dns from 'node:dns'
import net from 'node:net'
import tls from 'node:tls'
import { cut, errMsg, guardedLookup, inScope, safeRequest, type Fetched } from './http.js'
import { Collector, type ScanContext, type Severity } from './types.js'

const MARK = 'sxprobe7731'

function tlsProbe(host: string, port: number, opts: { minVersion?: any; maxVersion?: any } = {}): Promise<any> {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, lookup: guardedLookup as any, timeout: 8000, ALPNProtocols: ['h2', 'http/1.1'], ...opts }, () => {
      const c: any = s.getPeerCertificate(true)
      const cipher = s.getCipher()
      const out = {
        authorized: s.authorized, error: s.authorizationError ? String(s.authorizationError) : null, protocol: s.getProtocol(), cipher: cipher?.name,
        validTo: c?.valid_to, validFrom: c?.valid_from, subject: c?.subject?.CN, issuer: c?.issuer?.O ?? c?.issuer?.CN, altNames: c?.subjectaltname, bits: c?.bits, curve: c?.asn1Curve ?? c?.nistCurve ?? null,
        selfSigned: c && c.issuer && c.subject && JSON.stringify(c.issuer) === JSON.stringify(c.subject),
        alpn: s.alpnProtocol || null,
      }
      s.end()
      resolve(out)
    })
    s.on('error', reject)
    s.on('timeout', () => s.destroy(new Error('Délai TLS dépassé')))
  })
}

const SENSITIVE_FILES: Array<{ path: string; test: (r: Fetched) => boolean; sev: Severity; title: string; desc: string; cwe: string }> = [
  { path: '/.git/HEAD', test: (r) => /^ref:\s|^[0-9a-f]{40}/.test(r.body.trim()), sev: 'HIGH', title: 'Dépôt Git exposé publiquement', desc: 'Le dossier .git est accessible : le code source et son historique peuvent être reconstitués.', cwe: 'CWE-538' },
  { path: '/.git/config', test: (r) => /\[core\]/.test(r.body), sev: 'HIGH', title: 'Configuration Git exposée', desc: 'Le fichier .git/config est téléchargeable (dépôts distants, identifiants éventuels).', cwe: 'CWE-538' },
  { path: '/.env', test: (r) => /^[A-Z][A-Z0-9_]*\s*=/m.test(r.body) && !isHtml(r), sev: 'CRITICAL', title: 'Fichier .env exposé publiquement', desc: 'Le fichier de configuration est téléchargeable : il contient généralement des secrets.', cwe: 'CWE-538' },
  { path: '/.svn/entries', test: (r) => /^\d+\s*$/m.test(r.body.slice(0, 20)) || /dir\n/.test(r.body), sev: 'HIGH', title: 'Métadonnées Subversion exposées', desc: 'Le dossier .svn est accessible.', cwe: 'CWE-538' },
  { path: '/.DS_Store', test: (r) => r.body.startsWith('\0\0\0\u0001Bud1'), sev: 'LOW', title: 'Fichier .DS_Store exposé', desc: 'Révèle la liste des fichiers du dossier.', cwe: 'CWE-538' },
  { path: '/phpinfo.php', test: (r) => /phpinfo\(\)|PHP Version/i.test(r.body), sev: 'HIGH', title: 'Page phpinfo accessible', desc: 'Expose la configuration complète du serveur PHP.', cwe: 'CWE-200' },
  { path: '/server-status', test: (r) => /Apache Server Status/i.test(r.body), sev: 'MEDIUM', title: 'Page Apache server-status accessible', desc: 'Expose les requêtes en cours et les adresses des clients.', cwe: 'CWE-200' },
  { path: '/actuator/env', test: (r) => /propertySources|systemProperties/.test(r.body), sev: 'CRITICAL', title: 'Spring Actuator /env exposé', desc: 'Expose les variables d\'environnement et secrets de l\'application.', cwe: 'CWE-200' },
  { path: '/actuator', test: (r) => /_links|"health"/.test(r.body) && !isHtml(r), sev: 'MEDIUM', title: 'Spring Actuator exposé', desc: 'Les points de terminaison de supervision sont accessibles sans authentification.', cwe: 'CWE-200' },
  { path: '/wp-config.php.bak', test: (r) => /DB_PASSWORD/.test(r.body), sev: 'CRITICAL', title: 'Sauvegarde wp-config exposée', desc: 'Les identifiants de base de données sont téléchargeables.', cwe: 'CWE-538' },
  { path: '/config.json', test: (r) => /(password|secret|api[_-]?key|token)/i.test(r.body) && r.body.trim().startsWith('{'), sev: 'HIGH', title: 'Fichier config.json contenant des secrets', desc: 'Un fichier de configuration JSON avec des clés sensibles est accessible.', cwe: 'CWE-538' },
  { path: '/backup.zip', test: (r) => r.body.startsWith('PK'), sev: 'HIGH', title: 'Archive de sauvegarde exposée', desc: 'Une archive est téléchargeable à la racine du site.', cwe: 'CWE-538' },
  { path: '/.htaccess', test: (r) => /RewriteRule|AuthType|Order\s/i.test(r.body), sev: 'LOW', title: 'Fichier .htaccess lisible', desc: 'La configuration du serveur web est exposée.', cwe: 'CWE-538' },
  { path: '/composer.json', test: (r) => /"require"/.test(r.body) && !isHtml(r), sev: 'LOW', title: 'composer.json exposé', desc: 'Révèle les dépendances et versions utilisées.', cwe: 'CWE-200' },
  { path: '/package.json', test: (r) => /"dependencies"|"name"/.test(r.body) && r.body.trim().startsWith('{'), sev: 'LOW', title: 'package.json exposé', desc: 'Révèle les dépendances et versions utilisées.', cwe: 'CWE-200' },
  { path: '/elmah.axd', test: (r) => /Error Log/i.test(r.body), sev: 'HIGH', title: 'Journal d\'erreurs ELMAH exposé', desc: 'Les erreurs détaillées (et parfois les sessions) sont consultables.', cwe: 'CWE-200' },
]
const isHtml = (r: Fetched) => (r.headers.get('content-type') ?? '').includes('html')

// Exemples de configuration (Nginx, Apache, Express) ajoutés aux recommandations des constats de configuration
const FIXES: Array<[RegExp, string]> = [
  [/HSTS manquant/i, 'Nginx : add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nApache : Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"\nExpress (helmet) : app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }))'],
  [/Content-Security-Policy manquante/i, "Nginx : add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\" always;\nCommencer en Content-Security-Policy-Report-Only pour vérifier qu'aucune ressource légitime n'est bloquée, puis passer en mode bloquant."],
  [/anti-clickjacking/i, 'Nginx : add_header X-Frame-Options "DENY" always;\nApache : Header always set X-Frame-Options "DENY"\nOu la directive CSP frame-ancestors \'none\' (ou la liste des domaines autorisés à intégrer la page).'],
  [/X-Content-Type-Options/i, 'Nginx : add_header X-Content-Type-Options "nosniff" always;\nApache : Header always set X-Content-Type-Options "nosniff"'],
  [/Referrer-Policy/i, 'Nginx : add_header Referrer-Policy "strict-origin-when-cross-origin" always;\nApache : Header always set Referrer-Policy "strict-origin-when-cross-origin"'],
  [/Permissions-Policy/i, 'Nginx : add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'],
  [/Cross-Origin-Opener-Policy/i, 'Nginx : add_header Cross-Origin-Opener-Policy "same-origin" always;'],
  [/Cookie « .* » sans attribut/i, 'Exemple : Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax\nExpress : res.cookie(name, value, { httpOnly: true, secure: true, sameSite: \'lax\' })\nPHP : session.cookie_secure=1, session.cookie_httponly=1, session.cookie_samesite=Lax'],
  [/HTTP non redirigé vers HTTPS/i, 'Nginx : server { listen 80; return 301 https://$host$request_uri; }\nApache : RewriteEngine On / RewriteCond %{HTTPS} off / RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]'],
  [/TLS 1\.0 \/ 1\.1 encore accepté|TLS 1\.3 non pris en charge|Protocole TLS obsolète/i, 'Nginx : ssl_protocols TLSv1.2 TLSv1.3;\nApache : SSLProtocol -all +TLSv1.2 +TLSv1.3'],
  [/Version du serveur exposée|Technologie exposée/i, 'Nginx : server_tokens off;\nApache : ServerTokens Prod et ServerSignature Off\nExpress : app.disable(\'x-powered-by\')'],
  [/Listage de répertoire/i, 'Nginx : autoindex off;\nApache : Options -Indexes'],
  [/Dépôt Git exposé|Configuration Git exposée|Fichier \.env exposé/i, 'Nginx : location ~ /\\.(git|env) { deny all; return 404; }\nApache : RedirectMatch 404 /\\.(git|env)\nPuis renouveler tout secret potentiellement exposé.'],
]
const withFix = (title: string, recommendation: string) => {
  const f = FIXES.find(([re]) => re.test(title))
  return f && !recommendation.includes(f[1]) ? `${recommendation}\n\nExemple de configuration :\n${f[1]}` : recommendation
}

const SQL_ERRORS = [/You have an error in your SQL syntax/i, /Warning: mysql_/i, /unterminated quoted string/i, /PG::SyntaxError/i, /ORA-\d{5}/, /Microsoft OLE DB Provider for SQL Server/i, /SQLSTATE\[/i, /SQLite3::|sqlite3\.OperationalError/i, /Unclosed quotation mark/i, /syntax error at or near/i, /MySqlException|MySQLSyntaxErrorException/i, /PDOException/i]
const STACK_TRACES = [/Traceback \(most recent call last\)/, /at [\w.$]+\([\w]+\.java:\d+\)/, /Stack trace:\s*#0/, /\bat\s+.+\.(js|ts):\d+:\d+\)?\s*$/m, /Exception in thread/, /System\.\w+Exception/, /Whoops! There was an error/i, /Laravel.*Exception|Illuminate\\/, /Django Version:|DEBUG = True/]

// Bibliothèques JavaScript : versions minimales considérées comme corrigées pour les vulnérabilités publiques majeures
const JS_LIBS: Array<{ name: string; re: RegExp; safe: string; cve: string }> = [
  { name: 'jQuery', re: /jquery[-.]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, safe: '3.5.0', cve: 'CVE-2020-11022/11023 (XSS)' },
  { name: 'jQuery UI', re: /jquery-ui[-.]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, safe: '1.13.2', cve: 'CVE-2022-31160 (XSS)' },
  { name: 'Bootstrap', re: /bootstrap[-.]?(\d+\.\d+(?:\.\d+)?)(?:\.min|\.bundle(?:\.min)?)?\.js/i, safe: '4.3.1', cve: 'CVE-2019-8331 (XSS)' },
  { name: 'AngularJS', re: /angular(?:\.min)?\.js|angular[-.](\d+\.\d+\.\d+)/i, safe: '1.8.4', cve: 'fin de vie, XSS multiples' },
  { name: 'Lodash', re: /lodash[-.]?(\d+\.\d+\.\d+)/i, safe: '4.17.21', cve: 'CVE-2021-23337 (injection de prototype)' },
  { name: 'Moment.js', re: /moment[-.]?(\d+\.\d+\.\d+)/i, safe: '2.29.4', cve: 'CVE-2022-31129 (ReDoS)' },
  { name: 'Vue', re: /vue[-.]?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, safe: '2.6.0', cve: 'XSS ancien' },
  { name: 'Handlebars', re: /handlebars[-.]?(\d+\.\d+\.\d+)/i, safe: '4.6.0', cve: 'CVE-2019-19919 (injection de prototype)' },
  { name: 'Underscore', re: /underscore[-.]?(\d+\.\d+\.\d+)/i, safe: '1.12.1', cve: 'CVE-2021-23358 (injection de code)' },
  { name: 'Axios', re: /axios[-.]?(\d+\.\d+\.\d+)/i, safe: '1.6.0', cve: 'CVE-2023-45857 (fuite de jeton CSRF)' },
  { name: 'DOMPurify', re: /purify[-.]?(\d+\.\d+\.\d+)/i, safe: '2.4.0', cve: 'contournements XSS publiés' },
  { name: 'TinyMCE', re: /tinymce[-.]?(\d+\.\d+\.\d+)/i, safe: '5.10.0', cve: 'CVE-2022-23494 (XSS)' },
  { name: 'CKEditor', re: /ckeditor[-.]?(\d+\.\d+\.\d+)/i, safe: '4.21.0', cve: 'XSS multiples' },
  { name: 'Swiper', re: /swiper[-.]?(\d+\.\d+\.\d+)/i, safe: '8.0.0', cve: 'version ancienne' },
]
// Plateformes et serveurs : versions en fin de vie (plus de correctif de sécurité) ou anciennes
const PLATFORMS: Array<{ name: string; re: RegExp; eol: (v: number[]) => 'EOL' | 'OLD' | null; note: string; fix: string }> = [
  { name: 'PHP', re: /PHP\/(\d+\.\d+(?:\.\d+)?)/i, eol: (v) => (v[0] < 8 || (v[0] === 8 && v[1] < 2) ? 'EOL' : v[0] === 8 && v[1] < 3 ? 'OLD' : null), note: 'PHP 8.1 et antérieurs ne reçoivent plus de correctifs de sécurité.', fix: 'Migrer vers une version de PHP maintenue (8.3 ou plus récente) et masquer X-Powered-By (expose_php = Off).' },
  { name: 'Apache httpd', re: /Apache\/(\d+\.\d+(?:\.\d+)?)/i, eol: (v) => (v[0] < 2 || (v[0] === 2 && v[1] < 4) ? 'EOL' : v[0] === 2 && v[1] === 4 && (v[2] ?? 0) < 58 ? 'OLD' : null), note: 'Apache 2.2 est en fin de vie ; les versions 2.4 anciennes comportent des vulnérabilités corrigées depuis.', fix: 'Mettre à jour Apache (2.4.58 ou plus récent) et activer ServerTokens Prod.' },
  { name: 'nginx', re: /nginx\/(\d+\.\d+(?:\.\d+)?)/i, eol: (v) => (v[0] < 1 || (v[0] === 1 && v[1] < 20) ? 'EOL' : v[0] === 1 && v[1] < 24 ? 'OLD' : null), note: 'Les branches nginx antérieures à 1.20 ne sont plus maintenues.', fix: 'Mettre à jour nginx vers une branche stable maintenue et activer server_tokens off.' },
  { name: 'Microsoft IIS', re: /Microsoft-IIS\/(\d+\.\d+)/i, eol: (v) => (v[0] < 10 ? 'EOL' : null), note: 'IIS 8.5 et antérieurs sont liés à des versions de Windows Server en fin de support.', fix: 'Migrer vers Windows Server et IIS 10 ou plus récents.' },
  { name: 'WordPress', re: /WordPress (\d+\.\d+(?:\.\d+)?)/i, eol: (v) => (v[0] < 6 ? 'EOL' : v[0] === 6 && v[1] < 5 ? 'OLD' : null), note: 'Les versions anciennes de WordPress cumulent des vulnérabilités publiques dans le cœur.', fix: 'Mettre à jour WordPress et ses extensions, activer les mises à jour automatiques, retirer la balise generator.' },
  { name: 'Drupal', re: /Drupal (\d+)(?:\.\d+)?/i, eol: (v) => (v[0] <= 7 ? 'EOL' : v[0] < 10 ? 'OLD' : null), note: 'Drupal 7 est en fin de vie depuis janvier 2025.', fix: 'Migrer vers Drupal 10 ou 11.' },
  { name: 'Joomla', re: /Joomla!? ?(\d+)(?:\.\d+)?/i, eol: (v) => (v[0] <= 3 ? 'EOL' : v[0] < 5 ? 'OLD' : null), note: 'Joomla 3 est en fin de vie depuis août 2023.', fix: 'Migrer vers Joomla 5.' },
  { name: 'OpenSSL (en-tête Server)', re: /OpenSSL\/(\d+\.\d+(?:\.\d+)?)/i, eol: (v) => (v[0] < 3 && !(v[0] === 1 && v[1] === 1) ? 'EOL' : v[0] === 1 ? 'OLD' : null), note: 'OpenSSL 1.0.x est en fin de vie ; 1.1.1 ne reçoit plus de correctifs.', fix: 'Mettre à jour OpenSSL (3.x) et ne pas exposer sa version.' },
]
const parseVer = (s: string) => s.split('.').map((x) => parseInt(x, 10) || 0)

// Fuites dans le code livré au navigateur (recherche de motifs ; les valeurs sont masquées dans la preuve)
const SECRETS: Array<{ name: string; re: RegExp; sev: Severity }> = [
  { name: "Clé d'accès AWS", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, sev: 'CRITICAL' },
  { name: 'Clé API Google', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, sev: 'HIGH' },
  { name: 'Clé secrète Stripe', re: /\bsk_live_[0-9a-zA-Z]{20,}\b/g, sev: 'CRITICAL' },
  { name: 'Jeton Slack', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, sev: 'HIGH' },
  { name: 'Jeton GitHub', re: /\b(ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b/g, sev: 'HIGH' },
  { name: 'Clé privée', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, sev: 'CRITICAL' },
  { name: 'Jeton JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, sev: 'MEDIUM' },
  { name: 'Jeton SendGrid', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, sev: 'HIGH' },
  { name: 'Jeton Twilio', re: /\bSK[0-9a-fA-F]{32}\b/g, sev: 'HIGH' },
  { name: 'URL de base de données avec identifiants', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>:@]+:[^\s"'<>@]+@[^\s"'<>]+/gi, sev: 'CRITICAL' },
  { name: 'Mot de passe en clair dans le code', re: /(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*["'][^"'\s]{8,}["']/gi, sev: 'MEDIUM' },
]
const mask = (s: string) => (s.length > 10 ? `${s.slice(0, 6)}…${s.slice(-2)} (${s.length} caractères)` : '…')
const cmpVer = (a: string, b: string) => {
  const x = a.split('.').map(Number), y = b.split('.').map(Number)
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0)
  return 0
}

/** Analyse de la Content-Security-Policy. */
export function analyzeCsp(csp: string): string[] {
  const issues: string[] = []
  const d: Record<string, string[]> = {}
  for (const part of csp.split(';')) {
    const [k, ...v] = part.trim().split(/\s+/)
    if (k) d[k.toLowerCase()] = v
  }
  const script = d['script-src'] ?? d['default-src'] ?? []
  if (!d['default-src'] && !d['script-src']) issues.push('ni default-src ni script-src : les scripts ne sont pas restreints')
  if (script.includes("'unsafe-inline'") && !script.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha"))) issues.push("script-src autorise 'unsafe-inline' sans nonce ni hash")
  if (script.includes("'unsafe-eval'")) issues.push("script-src autorise 'unsafe-eval'")
  if (script.includes('*') || script.some((s) => /^https?:$/.test(s))) issues.push('script-src autorise toute origine (* ou https:)')
  if (script.some((s) => /^https?:\/\/\*\./.test(s))) issues.push('script-src autorise des sous-domaines génériques')
  if (!d['object-src'] && !(d['default-src'] ?? []).includes("'none'")) issues.push("object-src absent (recommandé : 'none')")
  if (!d['base-uri']) issues.push("base-uri absent (recommandé : 'self')")
  if (!d['frame-ancestors']) issues.push('frame-ancestors absent (clickjacking)')
  if (d['report-only']) issues.push('politique en mode report-only uniquement')
  return issues
}

export async function runSecurity(ctx: ScanContext, col: Collector): Promise<void> {
  const app = ctx.app
  const add = (severity: Severity, title: string, description: string, resource: string, evidence: string, recommendation: string, category: string, cwe = '', owasp = '') =>
    col.add({ severity, title, description, resource, evidence: cut(evidence, 600), recommendation: withFix(title, recommendation), category, cwe, owasp })
  const get = (url: string, o: any = {}) => safeRequest(url, { scope: ctx.scope, ...o })
  // Contrôles de lecture seule : une seconde tentative en cas d'échec réseau, puis décompte comme « non concluant » (affiché dans la synthèse)
  col.info.inconclusive = 0
  const probe = async (url: string, o: any = {}) => {
    try { return await get(url, o) } catch (e1) {
      try { return await get(url, o) } catch (e2) { col.info.inconclusive++; throw e2 }
    }
  }

  await ctx.progress(5, 'Sécurité : connexion à la cible')
  const page = await get(app.url)
  const h = page.headers
  const u = new URL(page.url)
  const https = u.protocol === 'https:'
  const html = page.body
  const base = `${u.protocol}//${u.host}`
  col.info.finalUrl = page.url
  col.info.status = page.status
  col.info.server = h.get('server') ?? ''
  const missing = (name: string) => `En-tête « ${name} » absent de la réponse HTTP ${page.status} de ${page.url}`

  // ===== Transport et TLS (6.2) =====
  await ctx.progress(10, 'Sécurité : transport et TLS')
  if (!https) {
    add('HIGH', 'Application servie sans HTTPS', 'Les échanges ne sont pas chiffrés : identifiants et données peuvent être interceptés.', page.url, `URL finale après redirections : ${page.url}`, 'Activer HTTPS avec un certificat valide et rediriger tout le trafic HTTP vers HTTPS.', 'TRANSPORT', 'CWE-319', 'A02:2021')
  } else {
    if (!u.port) {
      try {
        const plain = await get(`http://${u.hostname}/`, { readBody: false, sameOriginOnly: false })
        if (new URL(plain.url).protocol === 'http:') add('MEDIUM', 'HTTP non redirigé vers HTTPS', 'La version HTTP du site répond sans rediriger vers HTTPS.', `http://${u.hostname}/`, `GET http://${u.hostname}/ → HTTP ${plain.status} sans redirection vers https`, 'Rediriger systématiquement (301) le trafic HTTP vers HTTPS.', 'TRANSPORT', 'CWE-319', 'A02:2021')
      } catch {}
    }
    const port = Number(u.port) || 443
    try {
      const t = await tlsProbe(u.hostname, port)
      const days = t.validTo ? Math.floor((new Date(t.validTo).getTime() - Date.now()) / 86400_000) : null
      col.info.tls = { ...t, daysLeft: days }
      if (!t.authorized) add('HIGH', 'Certificat TLS non valide', 'Le certificat présenté ne peut pas être validé (chaîne, nom de domaine ou expiration).', u.host, `Erreur de validation : ${t.error} — sujet : ${t.subject}, émetteur : ${t.issuer}${t.selfSigned ? ' (auto-signé)' : ''}`, 'Installer un certificat valide couvrant ce nom de domaine avec la chaîne complète.', 'TLS', 'CWE-295', 'A02:2021')
      else if (days !== null && days < 30) add(days < 7 ? 'HIGH' : 'MEDIUM', 'Certificat TLS bientôt expiré', `Le certificat expire dans ${days} jour(s).`, u.host, `valid_to : ${t.validTo}`, 'Renouveler le certificat et automatiser le renouvellement.', 'TLS', 'CWE-295', 'A02:2021')
      if (t.bits && !t.curve && t.bits < 2048) add('MEDIUM', 'Clé RSA du certificat trop courte', `La clé publique RSA fait ${t.bits} bits.`, u.host, `bits : ${t.bits}`, 'Utiliser une clé RSA de 2048 bits minimum ou une clé ECDSA P-256.', 'TLS', 'CWE-326', 'A02:2021')
      if (t.protocol === 'TLSv1' || t.protocol === 'TLSv1.1') add('MEDIUM', 'Protocole TLS obsolète négocié', 'Le serveur négocie une version de TLS dépréciée.', u.host, `Protocole négocié : ${t.protocol}`, "Désactiver TLS 1.0 et 1.1, n'autoriser que TLS 1.2 et 1.3.", 'TLS', 'CWE-326', 'A02:2021')
      if (t.cipher && /RC4|DES|NULL|EXPORT|MD5/i.test(t.cipher)) add('HIGH', 'Suite de chiffrement faible', 'La suite négociée est considérée comme cassée ou obsolète.', u.host, `Cipher : ${t.cipher}`, 'Restreindre les suites aux algorithmes modernes (AES-GCM, ChaCha20).', 'TLS', 'CWE-327', 'A02:2021')
      // Prise en charge de TLS 1.3 : simple négociation limitée à cette version
      try {
        const modern = await tlsProbe(u.hostname, port, { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' })
        col.info.tls.tls13 = modern.protocol === 'TLSv1.3'
      } catch {
        col.info.tls.tls13 = false
      }
      if (col.info.tls.tls13 === false) add('LOW', 'TLS 1.3 non pris en charge', 'Le serveur ne négocie pas TLS 1.3, qui supprime les suites obsolètes et accélère la connexion.', u.host, `Négociation en TLS 1.3 refusée ; version négociée par défaut : ${t.protocol}`, 'Activer TLS 1.3 sur le serveur ou le répartiteur de charge (en conservant TLS 1.2).', 'TLS', 'CWE-326', 'A02:2021')
      // Le serveur accepte-t-il encore TLS 1.0/1.1 ? (tentative volontairement limitée aux anciennes versions)
      try {
        const old = await tlsProbe(u.hostname, port, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1' })
        if (old.protocol) add('MEDIUM', 'TLS 1.0 / 1.1 encore accepté', 'Le serveur accepte des versions de TLS dépréciées, vulnérables à des attaques connues (BEAST, POODLE sur TLS).', u.host, `Connexion établie en ${old.protocol}`, 'Désactiver TLS 1.0 et 1.1 côté serveur.', 'TLS', 'CWE-326', 'A02:2021')
      } catch {}
    } catch (e) {
      col.info.tlsError = errMsg(e)
    }
    const hsts = h.get('strict-transport-security')
    if (!hsts) add('MEDIUM', 'En-tête HSTS manquant', "Sans HSTS, un navigateur peut être forcé à utiliser HTTP lors d'une attaque de type downgrade.", page.url, missing('Strict-Transport-Security'), 'Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains', 'HEADERS', 'CWE-319', 'A05:2021')
    else {
      const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0)
      if (age < 15552000) add('LOW', 'HSTS avec durée trop courte', 'La durée max-age est inférieure à 180 jours.', page.url, `Strict-Transport-Security: ${hsts}`, 'Porter max-age à 31536000 (1 an) au minimum.', 'HEADERS', 'CWE-319', 'A05:2021')
      if (age >= 31536000 && /includeSubDomains/i.test(hsts) && !/preload/i.test(hsts)) add('INFO', 'HSTS sans directive preload', 'Le site remplit les conditions de la liste de préchargement HSTS des navigateurs mais ne la demande pas : la première visite reste exposée à une rétrogradation.', page.url, `Strict-Transport-Security: ${hsts}`, 'Ajouter la directive preload et inscrire le domaine sur hstspreload.org.', 'HEADERS', 'CWE-319', 'A05:2021')
      if (!/includeSubDomains/i.test(hsts)) add('INFO', 'HSTS sans includeSubDomains', 'Les sous-domaines ne bénéficient pas de la protection HSTS.', page.url, `Strict-Transport-Security: ${hsts}`, 'Ajouter includeSubDomains si tous les sous-domaines sont en HTTPS.', 'HEADERS', '', 'A05:2021')
    }
    const mixed = html.match(/<(script|img|iframe|link|video|audio|source)\b[^>]*(?:src|href)\s*=\s*["']http:\/\/[^"']+["'][^>]*>/i)
    if (mixed) add('MEDIUM', 'Contenu mixte (ressource HTTP sur page HTTPS)', 'Une ressource est chargée en clair depuis une page chiffrée.', page.url, mixed[0], 'Charger toutes les ressources en HTTPS.', 'TRANSPORT', 'CWE-319', 'A02:2021')
  }

  // ===== En-têtes de sécurité =====
  await ctx.progress(18, 'Sécurité : en-têtes HTTP')
  const cookiesHdr: string[] = (h as any).getSetCookie?.() ?? []
  // Relevé détaillé des en-têtes (affiché dans l'onglet « Analyse sécurité » et le rapport)
  const hdr = (name: string, verdict: (v: string | null) => [string, string]) => { const v = h.get(name); const [state, note] = verdict(v); return { name, value: v ? cut(v, 160) : null, state, note } }
  col.info.headers = [
    hdr('Strict-Transport-Security', (v) => (!https ? ['N/A', 'Site servi en HTTP'] : !v ? ['ABSENT', 'Rétrogradation HTTPS → HTTP possible'] : Number(/max-age=(\d+)/i.exec(v)?.[1] ?? 0) < 15552000 ? ['FAIBLE', 'max-age inférieur à 180 jours'] : /includeSubDomains/i.test(v) ? ['OK', /preload/i.test(v) ? 'Durée longue, sous-domaines, preload' : 'Durée longue et sous-domaines'] : ['PARTIEL', 'Sans includeSubDomains'])),
    hdr('Content-Security-Policy', (v) => (!v ? ['ABSENT', "L'impact d'une injection de script n'est pas limité"] : analyzeCsp(v).length ? ['PARTIEL', analyzeCsp(v).join(' ; ')] : ['OK', 'Politique restrictive'])),
    hdr('X-Frame-Options', (v) => (v ? ['OK', v] : /frame-ancestors/i.test(h.get('content-security-policy') ?? '') ? ['OK', 'Couvert par CSP frame-ancestors'] : ['ABSENT', 'Intégration en iframe possible (clickjacking)'])),
    hdr('X-Content-Type-Options', (v) => (/nosniff/i.test(v ?? '') ? ['OK', 'nosniff'] : ['ABSENT', 'Détournement de type MIME possible'])),
    hdr('Referrer-Policy', (v) => (!v ? ['ABSENT', 'URL internes transmises aux sites tiers'] : /unsafe-url|^origin-when-cross-origin$/i.test(v) ? ['FAIBLE', v] : ['OK', v])),
    hdr('Permissions-Policy', (v) => (v ? ['OK', 'Fonctionnalités restreintes'] : ['ABSENT', 'Caméra, micro, géolocalisation non restreints'])),
    hdr('Cross-Origin-Opener-Policy', (v) => (v ? ['OK', v] : ['ABSENT', 'Isolation des fenêtres non garantie'])),
    hdr('Cross-Origin-Resource-Policy', (v) => (v ? ['OK', v] : ['INFO', 'Non défini (optionnel)'])),
    hdr('Cache-Control', (v) => (!v ? ['INFO', 'Non défini'] : /no-store|private/i.test(v) ? ['OK', v] : cookiesHdr.length ? ['FAIBLE', 'Réponse avec cookie potentiellement mise en cache'] : ['INFO', v])),
    hdr('Server', (v) => (!v ? ['OK', 'Non divulgué'] : /\d/.test(v) ? ['FAIBLE', 'Version divulguée'] : ['INFO', v])),
    hdr('X-Powered-By', (v) => (v ? ['FAIBLE', 'Technologie divulguée'] : ['OK', 'Non divulgué'])),
    hdr('Set-Cookie', () => (cookiesHdr.length ? [cookiesHdr.every((c) => /;\s*httponly/i.test(c) && (!https || /;\s*secure/i.test(c)) && /;\s*samesite/i.test(c)) ? 'OK' : 'PARTIEL', `${cookiesHdr.length} cookie(s)`] : ['INFO', 'Aucun cookie posé'])),
  ]
  const csp = h.get('content-security-policy')
  if (!csp) add('MEDIUM', 'Content-Security-Policy manquante', "Sans CSP, l'impact d'une injection de script (XSS) n'est pas limité par le navigateur.", page.url, missing('Content-Security-Policy'), "Définir une politique CSP restrictive (default-src 'self' au minimum).", 'HEADERS', 'CWE-1021', 'A05:2021')
  else {
    const issues = analyzeCsp(csp)
    if (issues.length) add('LOW', 'Content-Security-Policy permissive', 'La politique CSP présente contient des directives qui affaiblissent la protection.', page.url, `${issues.join(' ; ')}\nCSP : ${cut(csp, 300)}`, "Retirer 'unsafe-inline'/'unsafe-eval', utiliser des nonces, définir object-src 'none', base-uri et frame-ancestors.", 'HEADERS', 'CWE-1021', 'A05:2021')
  }
  if (!h.get('x-frame-options') && !(csp && /frame-ancestors/i.test(csp))) add('MEDIUM', 'Protection anti-clickjacking absente', 'La page peut être intégrée dans une iframe par un site tiers.', page.url, `${missing('X-Frame-Options')} ; pas de directive frame-ancestors dans la CSP`, "Ajouter X-Frame-Options: DENY ou la directive CSP frame-ancestors 'none'.", 'HEADERS', 'CWE-1021', 'A05:2021')
  if (!h.get('x-content-type-options')) add('LOW', 'X-Content-Type-Options manquant', 'Le navigateur peut interpréter un fichier avec un type différent de celui annoncé.', page.url, missing('X-Content-Type-Options'), 'Ajouter : X-Content-Type-Options: nosniff', 'HEADERS', 'CWE-16', 'A05:2021')
  if (!h.get('referrer-policy')) add('LOW', 'Referrer-Policy manquante', 'Les URL internes peuvent être transmises à des sites tiers.', page.url, missing('Referrer-Policy'), 'Ajouter : Referrer-Policy: strict-origin-when-cross-origin', 'HEADERS', 'CWE-200', 'A05:2021')
  if (!h.get('permissions-policy')) add('INFO', 'Permissions-Policy manquante', 'Les fonctionnalités sensibles du navigateur (caméra, micro, géolocalisation) ne sont pas restreintes.', page.url, missing('Permissions-Policy'), 'Déclarer une Permissions-Policy limitant les fonctionnalités inutilisées.', 'HEADERS', '', 'A05:2021')
  if (!(h.get('cross-origin-opener-policy'))) add('INFO', 'Cross-Origin-Opener-Policy absente', 'Isolation des fenêtres ouvertes non garantie.', page.url, missing('Cross-Origin-Opener-Policy'), 'Ajouter : Cross-Origin-Opener-Policy: same-origin', 'HEADERS', '', 'A05:2021')
  const cc = h.get('cache-control') ?? ''
  if (cookiesHdr.length && !/no-store|private/i.test(cc)) add('LOW', 'Réponse avec cookie mise en cache', 'Une réponse qui pose un cookie ne déclare pas Cache-Control: no-store/private : un cache intermédiaire pourrait la conserver.', page.url, `Cache-Control: ${cc || '(absent)'} — ${cookiesHdr.length} Set-Cookie`, 'Ajouter Cache-Control: no-store (ou private) sur les réponses personnalisées.', 'HEADERS', 'CWE-525', 'A05:2021')

  // ===== Divulgation d'informations =====
  const server = h.get('server')
  // Plateformes et serveurs en fin de vie ou anciens : corrélation avec les versions divulguées
  {
    const gen = /<meta[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']/i.exec(html)?.[1] ?? ''
    const sources: Array<[string, string]> = [['Server', server ?? ''], ['X-Powered-By', h.get('x-powered-by') ?? ''], ['meta generator', gen]]
    for (const [src, val] of sources) {
      if (!val) continue
      for (const pf of PLATFORMS) {
        const m = pf.re.exec(val)
        if (!m) continue
        const state = pf.eol(parseVer(m[1]))
        if (state === 'EOL') add('HIGH', `${pf.name} ${m[1]} en fin de vie`, `${pf.note} Les vulnérabilités publiées pour cette version ne seront pas corrigées.`, page.url, `${src}: ${cut(val, 120)}`, pf.fix, 'DEPENDENCIES', 'CWE-1104', 'A06:2021')
        else if (state === 'OLD') add('MEDIUM', `${pf.name} ${m[1]} obsolète`, `Version ancienne de ${pf.name} : des correctifs de sécurité ont été publiés depuis.`, page.url, `${src}: ${cut(val, 120)}`, pf.fix, 'DEPENDENCIES', 'CWE-1104', 'A06:2021')
      }
    }
  }
  if (server && /\d/.test(server)) add('LOW', 'Version du serveur exposée', 'La version du serveur facilite la recherche de vulnérabilités connues.', page.url, `Server: ${server}`, "Masquer la version dans l'en-tête Server.", 'DISCLOSURE', 'CWE-200', 'A05:2021')
  for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
    const v = h.get(name)
    if (v) add('LOW', `Technologie exposée (${name})`, 'La technologie utilisée est divulguée inutilement.', page.url, `${name}: ${v}`, `Supprimer l'en-tête ${name}.`, 'DISCLOSURE', 'CWE-200', 'A05:2021')
  }
  const comments = [...html.matchAll(/<!--([\s\S]*?)-->/g)].map((m) => m[1]).filter((c) => /(todo|fixme|password|mot de passe|secret|api[_-]?key|debug|hack)/i.test(c))
  if (comments.length) add('INFO', 'Commentaires HTML sensibles', 'Des commentaires contiennent des mots-clés révélateurs (TODO, password, debug…).', page.url, comments.slice(0, 3).map((c) => cut(c.trim(), 120)).join(' | '), 'Retirer les commentaires de développement du code livré en production.', 'DISCLOSURE', 'CWE-615', 'A05:2021')
  const emails = new Set([...html.matchAll(/[\w.+-]+@[\w-]+\.[\w.-]+/g)].map((m) => m[0]).filter((e) => !/\.(png|jpg|svg|js|css)$/i.test(e)))
  if (emails.size > 3) add('INFO', 'Adresses e-mail exposées en clair', `${emails.size} adresses e-mail figurent dans la page (collecte par des robots).`, page.url, [...emails].slice(0, 5).join(', '), 'Obfusquer ou protéger les adresses si elles ne doivent pas être collectées.', 'DISCLOSURE', 'CWE-200', '')

  // ===== Authentification HTTP (WWW-Authenticate) =====
  const wwwAuth = h.get('www-authenticate')
  if (wwwAuth && /^basic/i.test(wwwAuth) && !https) add('HIGH', 'Authentification HTTP Basic sans chiffrement', 'Le serveur demande des identifiants HTTP Basic sur une connexion non chiffrée : ils circulent en clair (base64).', page.url, `WWW-Authenticate: ${cut(wwwAuth, 120)}`, 'Servir la ressource en HTTPS et préférer une authentification applicative avec jetons.', 'AUTH', 'CWE-319', 'A02:2021')
  else if (wwwAuth) add('INFO', 'Authentification HTTP demandée par le serveur', 'La page principale est protégée par une authentification HTTP : vérifier la politique de mots de passe et la limitation des tentatives côté serveur.', page.url, `WWW-Authenticate: ${cut(wwwAuth, 120)}`, 'Conserver HTTPS, limiter les tentatives et journaliser les échecs.', 'AUTH', 'CWE-287', 'A07:2021')

  // ===== Cookies =====
  for (const c of cookiesHdr.slice(0, 10)) {
    const name = c.split('=')[0].trim()
    const sensitive = /sess|sid|token|auth|jwt|remember/i.test(name)
    const lacks: string[] = []
    if (https && !/;\s*secure/i.test(c)) lacks.push('Secure')
    if (!/;\s*httponly/i.test(c)) lacks.push('HttpOnly')
    if (!/;\s*samesite/i.test(c)) lacks.push('SameSite')
    if (lacks.length) add(sensitive ? 'MEDIUM' : 'LOW', `Cookie « ${name} » sans attribut ${lacks.join(', ')}`, 'Les attributs de sécurité du cookie sont incomplets.', page.url, `Set-Cookie: ${c.replace(/=([^;]{6})[^;]*/, '=$1…')}`, 'Définir les attributs Secure, HttpOnly et SameSite sur les cookies.', 'COOKIES', 'CWE-614', 'A05:2021')
    if (sensitive && https && !/^__(Host|Secure)-/.test(name)) add('INFO', `Cookie de session « ${name} » sans préfixe __Host-`, 'Les préfixes de cookie renforcent la liaison au domaine et au chemin.', page.url, `Nom : ${name}`, 'Renommer le cookie avec le préfixe __Host- (Secure, Path=/, sans Domain).', 'COOKIES', 'CWE-614', '')
  }

  // ===== Formulaires et contenu =====
  await ctx.progress(26, 'Sécurité : analyse du contenu')
  const forms = html.match(/<form\b[\s\S]*?<\/form>/gi) ?? []
  for (const form of forms.slice(0, 10)) {
    const tag = form.match(/<form\b[^>]*>/i)?.[0] ?? ''
    const action = /action\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1]
    if (/type\s*=\s*["']?password/i.test(form)) {
      if (!https) add('HIGH', 'Mot de passe transmis sans chiffrement', 'Un formulaire contenant un champ mot de passe est servi en HTTP.', page.url, cut(tag, 200), 'Servir et soumettre ce formulaire exclusivement en HTTPS.', 'AUTH', 'CWE-319', 'A02:2021')
      if (action && /^http:\/\//i.test(action)) add('HIGH', 'Formulaire de connexion soumis en HTTP', "L'action du formulaire pointe vers une URL non chiffrée.", page.url, cut(tag, 200), 'Soumettre le formulaire vers une URL HTTPS.', 'AUTH', 'CWE-319', 'A02:2021')
      if (/<input[^>]*type\s*=\s*["']?password[^>]*autocomplete\s*=\s*["']?on/i.test(form)) add('INFO', 'Autocomplétion activée sur un champ mot de passe', 'Le navigateur peut mémoriser le mot de passe sur un poste partagé.', page.url, cut(tag, 160), 'Laisser le navigateur gérer (sans autocomplete=on) ou utiliser autocomplete="current-password".', 'AUTH', 'CWE-522', '')
    }
    if (/method\s*=\s*["']?post/i.test(tag) && !/name\s*=\s*["']?[^"'>\s]*(csrf|token|nonce|authenticity|_token|xsrf)/i.test(form)) {
      add('INFO', 'Jeton anti-CSRF non visible dans un formulaire POST', "Aucun champ de type jeton n'a été repéré. Constat non confirmé : la protection peut reposer sur un autre mécanisme (cookie SameSite, en-tête).", page.url, cut(tag, 200), 'Vérifier manuellement la protection CSRF de ce formulaire.', 'CSRF', 'CWE-352', 'A01:2021')
    }
  }
  // Scripts externes sans intégrité (SRI)
  const extScripts = [...html.matchAll(/<script\b[^>]*\ssrc\s*=\s*["']([^"']+)["'][^>]*>/gi)].filter((m) => /^https?:\/\//i.test(m[1]) && !m[1].startsWith(base) && !/\sintegrity\s*=/i.test(m[0]))
  if (extScripts.length) add('LOW', 'Scripts tiers sans Subresource Integrity', `${extScripts.length} script(s) chargé(s) depuis un domaine tiers sans attribut integrity : une compromission du CDN compromettrait la page.`, page.url, extScripts.slice(0, 4).map((m) => m[1]).join('\n'), 'Ajouter integrity="sha384-…" et crossorigin="anonymous" sur les scripts tiers, ou les héberger localement.', 'SUPPLYCHAIN', 'CWE-829', 'A08:2021')
  // Bibliothèques JavaScript obsolètes (6.3, détection par nom de fichier)
  for (const m of html.matchAll(/(?:src)\s*=\s*["']([^"']+\.js)[^"']*["']/gi)) {
    for (const lib of JS_LIBS) {
      const v = lib.re.exec(m[1])?.[1]
      if (v && /^\d+\.\d+/.test(v) && cmpVer(v, lib.safe) < 0) add('MEDIUM', `${lib.name} ${v} obsolète`, `Cette version de ${lib.name} est antérieure à ${lib.safe} et concernée par des vulnérabilités publiées (${lib.cve}).`, m[1], `Script : ${cut(m[1], 160)}`, `Mettre à jour ${lib.name} vers la version ${lib.safe} ou plus récente.`, 'DEPENDENCIES', 'CWE-1104', 'A06:2021')
    }
  }
  // Cibles _blank sans noopener (tabnabbing)
  const blank = [...html.matchAll(/<a\b[^>]*target\s*=\s*["']?_blank[^>]*>/gi)].filter((m) => !/rel\s*=\s*["'][^"']*(noopener|noreferrer)/i.test(m[0]))
  if (blank.length) add('INFO', 'Liens target=_blank sans rel=noopener', `${blank.length} lien(s) ouvrent un nouvel onglet sans rel="noopener" : la page cible pourrait manipuler l'onglet d'origine (anciens navigateurs).`, page.url, cut(blank[0][0], 160), 'Ajouter rel="noopener noreferrer" sur les liens externes.', 'CONTENT', 'CWE-1022', '')

  // ===== Recensement de la surface d'attaque (inventaire passif) =====
  {
    const sameHostPaths = new Set<string>(), externalHosts = new Set<string>(), entryPoints = new Set<string>(), sso = new Set<string>()
    let params = 0
    for (const m of html.matchAll(/(?:href|action)\s*=\s*["']([^"'#\s]+)["']/gi)) {
      try {
        const l = new URL(m[1], page.url)
        if (!/^https?:$/.test(l.protocol)) continue
        if (l.origin === u.origin) {
          if (sameHostPaths.size < 60) sameHostPaths.add(l.pathname)
          params += [...l.searchParams.keys()].length
          if (/(login|signin|sign-in|connexion|auth|logout|register|inscription|signup|account|compte|admin|dashboard|password|reset|api\/)/i.test(l.pathname)) entryPoints.add(l.pathname)
        } else externalHosts.add(l.host)
        if (/oauth|openid|saml|\/auth\/(google|github|microsoft|facebook|apple)|accounts\.google\.com|login\.microsoftonline\.com|github\.com\/login/i.test(l.href)) sso.add(l.host)
      } catch {}
    }
    const formList = forms.slice(0, 20).map((form) => {
      const tag = form.match(/<form\b[^>]*>/i)?.[0] ?? ''
      return { method: (/method\s*=\s*["']?(\w+)/i.exec(tag)?.[1] ?? 'GET').toUpperCase(), action: /action\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1] ?? '', password: /type\s*=\s*["']?password/i.test(form), file: /type\s*=\s*["']?file/i.test(form), fields: (form.match(/<(input|select|textarea)\b/gi) ?? []).length }
    })
    const scriptHosts = new Set<string>(), iframeHosts = new Set<string>()
    for (const m of html.matchAll(/<script\b[^>]*\ssrc\s*=\s*["']([^"']+)["']/gi)) { try { const l = new URL(m[1], page.url); if (l.origin !== u.origin) scriptHosts.add(l.host) } catch {} }
    for (const m of html.matchAll(/<iframe\b[^>]*\ssrc\s*=\s*["']([^"']+)["']/gi)) { try { const l = new URL(m[1], page.url); if (l.origin !== u.origin) iframeHosts.add(l.host) } catch {} }
    const tech = new Set<string>()
    if (server) tech.add(server.split(' ')[0])
    for (const name of ['x-powered-by', 'x-aspnet-version', 'x-generator']) { const v = h.get(name); if (v) tech.add(v) }
    const gen = /<meta[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']/i.exec(html)?.[1]
    if (gen) tech.add(gen)
    const hints: Array<[RegExp, string]> = [[/wp-content|wp-includes/i, 'WordPress'], [/\/_next\//, 'Next.js'], [/\/_nuxt\//, 'Nuxt'], [/drupal/i, 'Drupal'], [/joomla/i, 'Joomla'], [/shopify/i, 'Shopify'], [/wix\.com/i, 'Wix'], [/laravel_session/i, 'Laravel'], [/csrftoken/i, 'Django'], [/JSESSIONID/i, 'Java'], [/ASP\.NET_SessionId|__RequestVerificationToken/i, 'ASP.NET'], [/PHPSESSID/i, 'PHP'], [/__VIEWSTATE/i, 'ASP.NET WebForms'], [/data-reactroot|__NEXT_DATA__/i, 'React'], [/ng-version/i, 'Angular']]
    const hay = html + '\n' + cookiesHdr.join('\n')
    for (const [re, name] of hints) if (re.test(hay)) tech.add(name)
    const cookieList = cookiesHdr.slice(0, 15).map((c) => { const name = c.split('=')[0].trim(); return { name, secure: /;\s*secure/i.test(c), httpOnly: /;\s*httponly/i.test(c), sameSite: (/;\s*samesite=([a-z]+)/i.exec(c)?.[1] ?? '').toLowerCase() || null, session: /sess|sid|token|auth|jwt|remember/i.test(name) } })
    const hstsHdr = h.get('strict-transport-security')
    col.info.surface = {
      finalUrl: page.url, status: page.status, https,
      paths: [...sameHostPaths].sort(), pathCount: sameHostPaths.size, params, externalHosts: [...externalHosts].slice(0, 30),
      forms: formList, loginForms: formList.filter((f) => f.password).length, uploadForms: formList.filter((f) => f.file).length,
      scriptHosts: [...scriptHosts], iframeHosts: [...iframeHosts], technologies: [...tech],
      cookies: cookieList,
      auth: { loginForm: formList.some((f) => f.password), wwwAuthenticate: wwwAuth ? wwwAuth.split(' ')[0] : null, sso: [...sso], entryPoints: [...entryPoints].sort().slice(0, 20) },
      headers: { csp: !!csp, xfo: !!h.get('x-frame-options'), xcto: !!h.get('x-content-type-options'), referrer: !!h.get('referrer-policy'), permissions: !!h.get('permissions-policy') },
      hsts: hstsHdr ? { present: true, maxAge: Number(/max-age=(\d+)/i.exec(hstsHdr)?.[1] ?? 0), includeSubDomains: /includeSubDomains/i.test(hstsHdr), preload: /preload/i.test(hstsHdr) } : { present: false },
    }
  }

  // ===== Fuites dans le code livré au navigateur (lecture seule) =====
  await ctx.progress(28, 'Sécurité : code client (secrets, source maps)')
  {
    const scripts = [...html.matchAll(/<script\b[^>]*\ssrc\s*=\s*["']([^"']+)["']/gi)].map((m) => { try { return new URL(m[1], page.url) } catch { return null } }).filter((l): l is URL => !!l && l.origin === u.origin && inScope(ctx.scope, l)).slice(0, ctx.profile === 'DEEP' ? 8 : 4)
    const sources: Array<[string, string]> = [[page.url, html]]
    let mapsExposed: string[] = []
    for (const l of scripts) {
      if (await ctx.cancelled()) return
      try {
        const js = await get(l.href, { maxBytes: 1_500_000 })
        if (js.status !== 200) continue
        sources.push([l.href, js.body])
        const map = /\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/.exec(js.body.slice(-400))?.[1]
        if (map && !map.startsWith('data:')) {
          try {
            const mu = new URL(map, l.href)
            if (mu.origin === u.origin) {
              const mr = await get(mu.href, { maxBytes: 200000 })
              if (mr.status === 200 && /"sources"\s*:/.test(mr.body)) mapsExposed.push(mu.href)
            }
          } catch {}
        }
      } catch {}
    }
    for (const [where, text] of sources) {
      for (const s of SECRETS) {
        const found = [...text.matchAll(s.re)].map((m) => m[0]).filter((v) => !/example|sample|xxxx|your[_-]?key|placeholder|00000000/i.test(v)).slice(0, 3)
        if (found.length) add(s.sev, `${s.name} exposé(e) dans le code client`, `Un motif ressemblant à « ${s.name.toLowerCase()} » figure dans le code livré au navigateur : toute personne visitant le site peut le lire. Vérifier s'il s'agit d'un secret réel ; s'il l'est, le considérer comme compromis.`, where, found.map(mask).join(' ; '), 'Retirer le secret du code client, le révoquer et le régénérer, le conserver côté serveur (variables d\'environnement) et faire transiter les appels sensibles par votre API.', 'EXPOSURE', 'CWE-798', 'A02:2021')
      }
      if (/localStorage\.setItem\(\s*["'](?:[^"']*(?:token|jwt|auth|session)[^"']*)["']/i.test(text)) add('LOW', "Jeton d'authentification stocké dans localStorage", 'Le code client enregistre un jeton dans localStorage : accessible à tout script exécuté sur la page (XSS, extension), sans protection HttpOnly.', where, cut(text.match(/localStorage\.setItem\(\s*["'][^"']*(?:token|jwt|auth|session)[^"']*["']/i)?.[0] ?? '', 120), 'Préférer un cookie de session HttpOnly + SameSite, ou limiter la durée de vie du jeton et le renouveler côté serveur.', 'AUTH', 'CWE-922', 'A07:2021')
    }
    if (mapsExposed.length) add('MEDIUM', 'Source maps JavaScript exposés', 'Les fichiers .map publiés permettent de reconstituer le code source original (logique métier, points de terminaison internes, commentaires).', mapsExposed[0], mapsExposed.slice(0, 4).join('\n'), 'Ne pas publier les source maps en production (ou les restreindre par authentification) et retirer la directive sourceMappingURL.', 'EXPOSURE', 'CWE-540', 'A05:2021')
    col.info.clientCode = { scripts: scripts.length, sourceMaps: mapsExposed.length }
  }

  // ===== Analyse des pages internes (lecture seule) : cohérence des protections, formulaires, scripts, bibliothèques =====
  await ctx.progress(30, 'Sécurité : analyse des pages internes')
  {
    const maxPages = ctx.profile === 'DEEP' ? 20 : 8
    const candidates: string[] = []
    const seen = new Set<string>([page.url])
    for (const m of html.matchAll(/href\s*=\s*["']([^"'#\s]+)["']/gi)) {
      try {
        const l = new URL(m[1], page.url)
        l.hash = ''
        if (l.origin !== u.origin || seen.has(l.href) || !inScope(ctx.scope, l)) continue
        if (/\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|json|xml|pdf|zip|woff2?|ttf|mp4|mp3|webmanifest|txt)$/i.test(l.pathname)) continue
        seen.add(l.href)
        // Les pages d'authentification et d'administration sont analysées en priorité
        if (/(login|signin|connexion|auth|register|inscription|account|compte|admin|dashboard|password|contact|checkout|panier|cart)/i.test(l.pathname)) candidates.unshift(l.href)
        else candidates.push(l.href)
      } catch {}
    }
    // Pages supplémentaires déclarées dans sitemap.xml (même origine, dans le périmètre)
    try {
      const sm = await get(`${base}/sitemap.xml`, { maxBytes: 300000 })
      if (sm.status === 200 && /<loc>/i.test(sm.body)) {
        for (const m of sm.body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
          try {
            const l = new URL(m[1])
            if (l.origin !== u.origin || seen.has(l.href) || !inScope(ctx.scope, l) || /\.(xml|pdf|png|jpe?g|gif|webp)$/i.test(l.pathname)) continue
            seen.add(l.href)
            candidates.push(l.href)
            if (candidates.length > 60) break
          } catch {}
        }
        col.info.sitemap = true
      }
    } catch {}
    const pages: any[] = [{ url: page.url, status: page.status, main: true, csp: !!csp, xfo: !!h.get('x-frame-options') || /frame-ancestors/i.test(csp ?? ''), hsts: !!h.get('strict-transport-security'), cookies: cookiesHdr.length, forms: forms.length, login: forms.some((f) => /type\s*=\s*["']?password/i.test(f)), extScripts: extScripts.length }]
    const noCsrf: string[] = [], httpLogin: string[] = [], sriPages: string[] = [], inconsistentCsp: string[] = [], inconsistentXfo: string[] = []
    for (const href of candidates.slice(0, maxPages)) {
      if (await ctx.cancelled()) return
      let r: Fetched
      try { r = await get(href, { maxBytes: 400000 }) } catch { continue }
      if (r.status >= 400 || !isHtml(r)) { pages.push({ url: href, status: r.status, skipped: true }); continue }
      const ph = r.headers, pb = r.body
      const pcsp = ph.get('content-security-policy')
      const pcookies: string[] = (ph as any).getSetCookie?.() ?? []
      const pforms = pb.match(/<form\b[\s\S]*?<\/form>/gi) ?? []
      const login = pforms.some((f) => /type\s*=\s*["']?password/i.test(f))
      const pext = [...pb.matchAll(/<script\b[^>]*\ssrc\s*=\s*["']([^"']+)["'][^>]*>/gi)].filter((m) => /^https?:\/\//i.test(m[1]) && !m[1].startsWith(base) && !/\sintegrity\s*=/i.test(m[0]))
      const info = { url: r.url, status: r.status, csp: !!pcsp, xfo: !!ph.get('x-frame-options') || /frame-ancestors/i.test(pcsp ?? ''), hsts: !!ph.get('strict-transport-security'), cookies: pcookies.length, forms: pforms.length, login, extScripts: pext.length }
      pages.push(info)
      if (login) {
        // Page de connexion : analyse spécifique (lecture seule)
        const lf = pforms.find((f) => /type\s*=\s*["']?password/i.test(f)) ?? ''
        const tag = lf.match(/<form\b[^>]*>/i)?.[0] ?? ''
        const action = /action\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1]
        try { if (action && new URL(action, r.url).origin !== u.origin) add('MEDIUM', 'Formulaire de connexion soumis vers un domaine tiers', 'Les identifiants sont envoyés à une autre origine que le site : vérifier qu\'il s\'agit bien d\'un fournisseur d\'identité légitime.', r.url, cut(tag, 200), 'Soumettre le formulaire vers votre propre domaine ou utiliser un flux OAuth/OpenID standard.', 'AUTH', 'CWE-601', 'A07:2021') } catch {}
        if (!pcsp) add('MEDIUM', 'Page de connexion sans Content-Security-Policy', "Une injection de script sur la page de connexion permettrait de capturer les identifiants saisis ; la CSP est la seconde ligne de défense.", r.url, 'Content-Security-Policy absent sur une page avec champ mot de passe', "Définir une CSP stricte au moins sur les pages d'authentification.", 'AUTH', 'CWE-1021', 'A05:2021')
        if (!/autocomplete\s*=\s*["']?(current-password|new-password)/i.test(lf)) add('INFO', 'Champ mot de passe sans autocomplete explicite', "L'attribut autocomplete=\"current-password\" aide les gestionnaires de mots de passe (mots de passe forts et uniques).", r.url, cut(lf.match(/<input[^>]*type\s*=\s*["']?password[^>]*>/i)?.[0] ?? '', 160), 'Ajouter autocomplete="current-password" (connexion) ou "new-password" (inscription).', 'AUTH', 'CWE-522', '')
        if (!/captcha|turnstile|hcaptcha|recaptcha/i.test(pb) && !/data-sitekey/i.test(pb)) add('INFO', 'Aucune protection anti-automatisation visible sur la connexion', "Aucun CAPTCHA ou défi n'a été repéré sur la page de connexion. Constat informatif : la limitation des tentatives peut être appliquée côté serveur sans élément visible.", r.url, 'Aucun marqueur CAPTCHA / Turnstile dans la page', 'Limiter les tentatives par compte et par adresse IP, journaliser les échecs, proposer la 2FA.', 'AUTH', 'CWE-307', 'A07:2021')
      }
      if (csp && !pcsp) inconsistentCsp.push(r.url)
      if (pages[0].xfo && !info.xfo) inconsistentXfo.push(r.url)
      if (login && !r.url.startsWith('https:')) httpLogin.push(r.url)
      if (pforms.some((f) => /method\s*=\s*["']?post/i.test(f) && !/name\s*=\s*["']?[^"'>\s]*(csrf|token|nonce|authenticity|_token|xsrf)/i.test(f))) noCsrf.push(r.url)
      if (pext.length) sriPages.push(r.url)
      if (/<(script|img|iframe|link|video|audio|source)\b[^>]*(?:src|href)\s*=\s*["']http:\/\/[^"']+["']/i.test(pb) && r.url.startsWith('https:')) add('MEDIUM', 'Contenu mixte (ressource HTTP sur page HTTPS)', 'Une ressource est chargée en clair depuis une page chiffrée.', r.url, cut(pb.match(/<(?:script|img|iframe|link|video|audio|source)\b[^>]*(?:src|href)\s*=\s*["']http:\/\/[^"']+["'][^>]*>/i)?.[0] ?? '', 200), 'Charger toutes les ressources en HTTPS.', 'TRANSPORT', 'CWE-319', 'A02:2021')
      for (const c of pcookies.slice(0, 10)) {
        const name = c.split('=')[0].trim()
        const lacks = [https && !/;\s*secure/i.test(c) && 'Secure', !/;\s*httponly/i.test(c) && 'HttpOnly', !/;\s*samesite/i.test(c) && 'SameSite'].filter(Boolean)
        if (lacks.length) add(/sess|sid|token|auth|jwt|remember/i.test(name) ? 'MEDIUM' : 'LOW', `Cookie « ${name} » sans attribut ${lacks.join(', ')}`, 'Les attributs de sécurité du cookie sont incomplets.', r.url, `Set-Cookie: ${c.replace(/=([^;]{6})[^;]*/, '=$1…')}`, 'Définir les attributs Secure, HttpOnly et SameSite sur les cookies.', 'COOKIES', 'CWE-614', 'A05:2021')
      }
      for (const m of pb.matchAll(/(?:src)\s*=\s*["']([^"']+\.js)[^"']*["']/gi)) {
        for (const lib of JS_LIBS) {
          const v = lib.re.exec(m[1])?.[1]
          if (v && /^\d+\.\d+/.test(v) && cmpVer(v, lib.safe) < 0) add('MEDIUM', `${lib.name} ${v} obsolète`, `Cette version de ${lib.name} est antérieure à ${lib.safe} et concernée par des vulnérabilités publiées (${lib.cve}).`, m[1], `Script : ${cut(m[1], 160)} (page ${r.url})`, `Mettre à jour ${lib.name} vers la version ${lib.safe} ou plus récente.`, 'DEPENDENCIES', 'CWE-1104', 'A06:2021')
        }
      }
      if (/(Traceback \(most recent call last\)|Stack trace:|Whoops! There was an error|Exception in thread)/.test(pb)) add('MEDIUM', 'Trace technique sur une page interne', 'Une page affiche une trace de pile ou des détails internes.', r.url, cut(pb.match(/(Traceback[^\n]*|Stack trace:[^\n]*|Whoops![^\n]*|Exception in thread[^\n]*)/)?.[0] ?? '', 160), 'Afficher une page d\'erreur générique en production et journaliser les détails côté serveur.', 'DISCLOSURE', 'CWE-209', 'A05:2021')
    }
    if (inconsistentCsp.length) add('MEDIUM', 'Content-Security-Policy absente sur certaines pages', `La page principale définit une CSP mais ${inconsistentCsp.length} page(s) interne(s) n'en ont pas : la protection est contournable en ciblant ces pages.`, base, inconsistentCsp.slice(0, 6).join('\n'), 'Appliquer la CSP au niveau du serveur ou du middleware pour toutes les réponses HTML.', 'HEADERS', 'CWE-1021', 'A05:2021')
    if (inconsistentXfo.length) add('MEDIUM', 'Protection anti-clickjacking absente sur certaines pages', `${inconsistentXfo.length} page(s) interne(s) peuvent être intégrées dans une iframe alors que la page principale est protégée.`, base, inconsistentXfo.slice(0, 6).join('\n'), 'Appliquer X-Frame-Options ou frame-ancestors sur toutes les réponses.', 'HEADERS', 'CWE-1021', 'A05:2021')
    for (const p of httpLogin) add('HIGH', 'Formulaire de connexion servi sans chiffrement', 'Un formulaire contenant un champ mot de passe est servi en HTTP : les identifiants peuvent être interceptés.', p, 'Champ type=password sur une page http://', 'Servir et soumettre ce formulaire exclusivement en HTTPS.', 'AUTH', 'CWE-319', 'A02:2021')
    if (noCsrf.length) add('INFO', `Formulaires POST sans jeton anti-CSRF visible (${noCsrf.length} page(s))`, "Aucun champ de type jeton n'a été repéré dans des formulaires POST. Constat non confirmé : la protection peut reposer sur un autre mécanisme (cookie SameSite, en-tête).", base, noCsrf.slice(0, 8).join('\n'), 'Vérifier manuellement la protection CSRF de ces formulaires.', 'CSRF', 'CWE-352', 'A01:2021')
    if (sriPages.length) add('LOW', `Scripts tiers sans Subresource Integrity sur ${sriPages.length} page(s) interne(s)`, 'Des pages internes chargent des scripts depuis des domaines tiers sans attribut integrity.', base, sriPages.slice(0, 8).join('\n'), 'Ajouter integrity et crossorigin sur les scripts tiers, ou les héberger localement.', 'SUPPLYCHAIN', 'CWE-829', 'A08:2021')
    col.info.pages = pages
    col.info.coverage = { pagesFound: candidates.length, pagesAnalyzed: pages.filter((p) => !p.skipped).length, profile: ctx.profile, active: ctx.active }
  }

  // ===== Fichiers et chemins sensibles (lecture seule) =====
  await ctx.progress(34, 'Sécurité : fichiers exposés')
  for (const sf of SENSITIVE_FILES) {
    if (await ctx.cancelled()) return
    try {
      const r = await probe(`${base}${sf.path}`, { maxBytes: 20000 })
      if (r.status === 200 && sf.test(r)) {
        const keys = sf.path === '/.env' ? ` — clés présentes (valeurs masquées) : ${[...r.body.matchAll(/^([A-Z][A-Z0-9_]*)\s*=/gm)].map((m) => m[1]).slice(0, 8).join(', ')}` : ''
        add(sf.sev, sf.title, sf.desc, `${base}${sf.path}`, `HTTP 200${keys || ` — début : ${cut(r.body.replace(/\s+/g, ' ').trim(), 100)}`}`, "Retirer le fichier de la racine web et bloquer son accès au niveau du serveur ; renouveler les secrets éventuellement exposés.", 'EXPOSURE', sf.cwe, 'A05:2021')
      }
    } catch {}
  }
  // Listage de répertoires
  for (const dir of ['/images/', '/uploads/', '/assets/', '/static/', '/backup/']) {
    try {
      const r = await probe(`${base}${dir}`, { maxBytes: 20000 })
      if (r.status === 200 && /<title>Index of|Directory listing for|<h1>Index of/i.test(r.body)) add('MEDIUM', `Listage de répertoire activé (${dir})`, 'Le serveur affiche le contenu du dossier : fichiers non référencés accessibles.', `${base}${dir}`, `HTTP 200 — page « Index of » détectée`, 'Désactiver l\'indexation des répertoires (Options -Indexes, autoindex off).', 'EXPOSURE', 'CWE-548', 'A05:2021')
    } catch {}
  }
  // robots.txt : chemins révélateurs
  try {
    const r = await probe(`${base}/robots.txt`, { maxBytes: 20000 })
    if (r.status === 200 && !isHtml(r)) {
      const dis = [...r.body.matchAll(/^Disallow:\s*(\S+)/gim)].map((m) => m[1]).filter((p) => /(admin|backup|private|secret|config|db|sql|old|tmp|test|staging|internal)/i.test(p))
      if (dis.length) add('INFO', 'robots.txt révèle des chemins sensibles', 'Le fichier robots.txt liste des chemins qui attirent l\'attention (administration, sauvegardes…).', `${base}/robots.txt`, dis.slice(0, 8).join(', '), 'Ne pas s\'appuyer sur robots.txt pour masquer des ressources ; protéger ces chemins par authentification.', 'DISCLOSURE', 'CWE-200', '')
    }
  } catch {}
  try {
    const r = await probe(`${base}/.well-known/security.txt`, { maxBytes: 5000 })
    col.info.securityTxt = r.status === 200 && /Contact:/i.test(r.body)
    if (!col.info.securityTxt) add('INFO', 'Fichier security.txt absent', 'Aucun point de contact sécurité publié (RFC 9116).', `${base}/.well-known/security.txt`, `HTTP ${r.status}`, 'Publier /.well-known/security.txt avec un contact pour les signalements de vulnérabilités.', 'GOVERNANCE', '', '')
  } catch {}

  // ===== Erreurs trop détaillées =====
  await ctx.progress(42, 'Sécurité : gestion des erreurs')
  try {
    const r = await probe(`${base}/sx-${MARK}-inexistant`, { maxBytes: 100000 })
    const trace = STACK_TRACES.find((re) => re.test(r.body))
    if (trace) add('MEDIUM', 'Page d\'erreur avec trace technique', 'Une ressource inexistante renvoie une trace de pile ou des détails internes.', `${base}/sx-${MARK}-inexistant`, `HTTP ${r.status} — extrait : ${cut(r.body.match(trace)?.[0] ?? '', 160)}`, 'Afficher une page d\'erreur générique en production et journaliser les détails côté serveur.', 'DISCLOSURE', 'CWE-209', 'A05:2021')
    if (r.status === 200 && !isHtml(r) === false && /404|not found|introuvable/i.test(r.body) === false) col.info.soft404 = true
  } catch {}

  // ===== DNS : SPF, DMARC, CAA =====
  await ctx.progress(48, 'Sécurité : configuration DNS')
  if (!net.isIP(u.hostname)) {
    const apex = u.hostname.split('.').slice(-2).join('.')
    const txt = async (name: string) => (await dns.promises.resolveTxt(name).catch(() => [])).map((r) => r.join(''))
    const spf = (await txt(apex)).find((t) => /^v=spf1/i.test(t))
    if (!spf) add('LOW', 'Enregistrement SPF absent', `Le domaine ${apex} ne publie pas de politique SPF : usurpation d'expéditeur facilitée.`, apex, 'Aucun TXT "v=spf1" trouvé', 'Publier un enregistrement SPF (ex. "v=spf1 include:… -all").', 'DNS', 'CWE-290', '')
    else if (/\+all/.test(spf)) add('MEDIUM', 'SPF permissif (+all)', 'La politique SPF autorise tout expéditeur.', apex, spf, 'Terminer la politique par -all ou ~all.', 'DNS', 'CWE-290', '')
    const dmarc = (await txt(`_dmarc.${apex}`)).find((t) => /^v=DMARC1/i.test(t))
    if (!dmarc) add('LOW', 'Enregistrement DMARC absent', `Le domaine ${apex} ne publie pas de politique DMARC.`, `_dmarc.${apex}`, 'Aucun TXT "v=DMARC1" trouvé', 'Publier un enregistrement DMARC (p=quarantine ou p=reject).', 'DNS', 'CWE-290', '')
    else if (/p=none/i.test(dmarc)) add('INFO', 'DMARC en mode surveillance (p=none)', 'La politique DMARC n\'impose aucune action sur les messages usurpés.', `_dmarc.${apex}`, dmarc, 'Passer progressivement à p=quarantine puis p=reject.', 'DNS', 'CWE-290', '')
    const dkimSel = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 'dkim', 's1', 'mandrill', 'zoho']
    const dkim = (await Promise.all(dkimSel.map((s) => txt(`${s}._domainkey.${apex}`)))).some((l) => l.some((t) => /v=DKIM1/i.test(t)))
    if (!dkim) add('INFO', 'DKIM non détecté sur les sélecteurs courants', `Aucune clé DKIM trouvée pour ${apex} sur ${dkimSel.length} sélecteurs usuels : les e-mails ne sont peut-être pas signés (ou utilisent un sélecteur spécifique).`, `_domainkey.${apex}`, `Sélecteurs testés : ${dkimSel.join(', ')}`, 'Signer les e-mails sortants avec DKIM et publier la clé publique dans le DNS.', 'DNS', 'CWE-290', '')
    const caa = await dns.promises.resolveCaa(apex).catch(() => [])
    if (!caa.length) add('INFO', 'Enregistrement CAA absent', 'Aucune restriction sur les autorités de certification habilitées à émettre pour ce domaine.', apex, 'Aucun enregistrement CAA', 'Publier un enregistrement CAA listant vos autorités de certification.', 'DNS', '', '')
    col.info.dns = { spf: !!spf, dmarc: !!dmarc, dkim, caa: caa.length > 0 }
  }

  // ===== Contrôles actifs non destructifs (autorisation ACTIVE requise) =====
  if (!ctx.active) {
    col.info.activeSkipped = true
    return
  }
  await ctx.progress(55, 'Sécurité : CORS et méthodes HTTP')
  // CORS : réflexion d'origine arbitraire
  try {
    const r = await get(page.url, { readBody: false, headers: { origin: 'https://sentinelx-check.invalid' } })
    const acao = r.headers.get('access-control-allow-origin'), acac = r.headers.get('access-control-allow-credentials')
    if (acao === 'https://sentinelx-check.invalid') add(acac === 'true' ? 'HIGH' : 'MEDIUM', 'CORS : origine arbitraire reflétée', `Le serveur renvoie l'origine envoyée dans Access-Control-Allow-Origin${acac === 'true' ? ' avec les identifiants autorisés' : ''} : un site tiers peut lire les réponses.`, page.url, `Origin: https://sentinelx-check.invalid → Access-Control-Allow-Origin: ${acao}${acac ? `, Access-Control-Allow-Credentials: ${acac}` : ''}`, 'Valider l\'origine contre une liste blanche stricte ; ne jamais combiner origine reflétée et credentials.', 'CORS', 'CWE-942', 'A05:2021')
    else if (acao === '*' && acac === 'true') add('MEDIUM', 'CORS : * avec credentials', 'Configuration CORS incohérente et dangereuse.', page.url, `Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true`, 'Restreindre les origines autorisées.', 'CORS', 'CWE-942', 'A05:2021')
    else if (acao === '*') add('INFO', 'CORS ouvert à toutes les origines', 'Toute origine peut lire les réponses publiques de cette ressource. À vérifier si des données sensibles sont exposées.', page.url, 'Access-Control-Allow-Origin: *', "Restreindre les origines autorisées si la ressource n'est pas publique.", 'CORS', 'CWE-942', 'A05:2021')
  } catch {}
  // Méthodes HTTP : OPTIONS et TRACE
  try {
    const r = await get(page.url, { method: 'OPTIONS', readBody: false })
    const allow = r.headers.get('allow') ?? r.headers.get('access-control-allow-methods') ?? ''
    col.info.allowedMethods = allow
    if (/\b(PUT|DELETE|PATCH)\b/i.test(allow) && !app.openapiUrl && app.type === 'WEB') add('INFO', 'Méthodes HTTP étendues annoncées', `Le serveur annonce les méthodes ${allow} sur la page principale.`, page.url, `Allow: ${allow}`, 'Vérifier que ces méthodes sont bien protégées par authentification.', 'CONFIG', 'CWE-749', 'A05:2021')
  } catch {}
  try {
    const r = await get(page.url, { method: 'TRACE', maxBytes: 5000 })
    if (r.status === 200 && /^TRACE \//m.test(r.body)) add('LOW', 'Méthode TRACE activée', 'TRACE renvoie la requête reçue et peut servir à voler des cookies (Cross-Site Tracing) dans certains contextes.', page.url, `TRACE → HTTP 200, corps commence par ${cut(r.body.split('\n')[0], 60)}`, 'Désactiver la méthode TRACE sur le serveur web.', 'CONFIG', 'CWE-16', 'A05:2021')
  } catch {}

  // Paramètres candidats : issus des liens internes de la page
  const params = new Map<string, string>() // url sans valeur → nom du paramètre
  for (const m of html.matchAll(/(?:href)\s*=\s*["']([^"'#\s]+\?[^"'#\s]+)["']/gi)) {
    try {
      const l = new URL(m[1], page.url)
      if (!inScope(ctx.scope, l)) continue
      for (const [k] of l.searchParams) if (params.size < 12) params.set(`${l.origin}${l.pathname}|${k}`, l.href)
    } catch {}
  }
  await ctx.progress(62, 'Sécurité : réflexion et injection (non destructif)')
  let n = 0
  for (const [key, href] of params) {
    if (await ctx.cancelled()) return
    if (n++ >= 8) break
    const name = key.split('|')[1]
    // Réflexion non échappée (XSS réfléchi potentiel) : marqueur inoffensif
    try {
      const probe = new URL(href)
      probe.searchParams.set(name, `${MARK}<"'`)
      const r = await get(probe.href, { maxBytes: 300000 })
      if (r.body.includes(`${MARK}<"'`)) add('HIGH', `Paramètre « ${name} » reflété sans échappement`, 'La valeur du paramètre est renvoyée telle quelle dans la page, caractères spéciaux compris : injection de script (XSS) probable.', probe.href, `GET ${name}=${MARK}<"' → le marqueur apparaît non échappé dans la réponse HTTP ${r.status}`, 'Échapper systématiquement les données à l\'affichage (HTML, attributs, JS) et déployer une CSP.', 'INJECTION', 'CWE-79', 'A03:2021')
      else if (r.body.includes(MARK)) add('INFO', `Paramètre « ${name} » reflété (échappé)`, 'La valeur est renvoyée dans la page mais les caractères spéciaux sont encodés. Constat informatif.', probe.href, `Le marqueur apparaît échappé`, 'Conserver l\'échappement ; vérifier les autres contextes (JS, attributs).', 'INJECTION', 'CWE-79', 'A03:2021')
      // Signature d'erreur SQL avec une apostrophe (aucune modification de données)
      const sq = new URL(href)
      sq.searchParams.set(name, `${sq.searchParams.get(name) ?? ''}'`)
      const r2 = await get(sq.href, { maxBytes: 300000 })
      const sig = SQL_ERRORS.find((re) => re.test(r2.body))
      if (sig) add('HIGH', `Erreur SQL déclenchée par le paramètre « ${name} »`, 'Une apostrophe dans le paramètre provoque une erreur de base de données visible : injection SQL probable. Preuve non destructive.', sq.href, `GET ${name}=…' → HTTP ${r2.status}, message : ${cut(r2.body.match(sig)?.[0] ?? '', 120)}`, 'Utiliser des requêtes préparées (paramétrées) et masquer les erreurs techniques.', 'INJECTION', 'CWE-89', 'A03:2021')
    } catch {}
  }
  // Redirection ouverte : paramètres classiques sur la page principale
  await ctx.progress(70, 'Sécurité : redirections ouvertes')
  for (const p of ['redirect', 'url', 'next', 'return', 'returnUrl', 'goto', 'dest', 'continue']) {
    if (await ctx.cancelled()) return
    try {
      const probe = new URL(page.url)
      probe.searchParams.set(p, 'https://sentinelx-check.invalid/')
      const r = await get(probe.href, { readBody: false, noFollow: true })
      const loc = r.headers.get('location') ?? ''
      if ([301, 302, 303, 307, 308].includes(r.status) && loc.startsWith('https://sentinelx-check.invalid')) {
        add('MEDIUM', `Redirection ouverte via « ${p} »`, 'Le site redirige vers une URL externe arbitraire fournie en paramètre : hameçonnage facilité.', probe.href, `GET ?${p}=https://sentinelx-check.invalid/ → HTTP ${r.status} Location: ${loc}`, "N'accepter que des chemins relatifs ou une liste blanche de destinations.", 'REDIRECT', 'CWE-601', 'A01:2021')
        break
      }
    } catch {}
  }
}
