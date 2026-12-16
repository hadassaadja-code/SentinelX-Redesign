// Audit de configuration des serveurs (infrastructure) : connexion SSH avec les identifiants fournis par l'organisation
// (clé privée ou mot de passe, chiffrés en base), commandes de lecture seule, et relevé de l'exposition des services
// depuis la plateforme. Aucune modification n'est faite sur le serveur ; aucune commande n'est fournie par l'utilisateur.
import ssh2 from 'ssh2'
import type { Client as SshClient, ConnectConfig } from 'ssh2'
const { Client } = ssh2
type Client = SshClient
import net from 'node:net'
import dns from 'node:dns'
import { prisma, asTenant, asPlatform, alert, safeJson } from './core.js'
import { decrypt } from './security.js'
import { isPrivateIp } from './scanners/http.js'
import { config } from './config.js'

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export type Check = { group: string; name: string; status: 'PASS' | 'FAIL' | 'INFO' | 'SKIP'; detail: string }
export type ServerFinding = { severity: Severity; title: string; description: string; evidence: string; recommendation: string; category: string; cwe?: string }
const SEV_WEIGHT: Record<Severity, number> = { CRITICAL: 40, HIGH: 20, MEDIUM: 8, LOW: 3, INFO: 0 }

/** Services usuels d'administration et de données : leur exposition publique est relevée (connexion TCP simple, sans échange). */
export const PORTS: Array<{ port: number; name: string; risky: boolean }> = [
  { port: 21, name: 'FTP', risky: true }, { port: 22, name: 'SSH', risky: false }, { port: 23, name: 'Telnet', risky: true }, { port: 25, name: 'SMTP', risky: false },
  { port: 80, name: 'HTTP', risky: false }, { port: 443, name: 'HTTPS', risky: false }, { port: 445, name: 'SMB', risky: true }, { port: 1433, name: 'SQL Server', risky: true },
  { port: 3306, name: 'MySQL / MariaDB', risky: true }, { port: 3389, name: 'RDP', risky: true }, { port: 5432, name: 'PostgreSQL', risky: true }, { port: 5900, name: 'VNC', risky: true },
  { port: 6379, name: 'Redis', risky: true }, { port: 8080, name: 'HTTP alternatif', risky: false }, { port: 9200, name: 'Elasticsearch', risky: true }, { port: 27017, name: 'MongoDB', risky: true },
]
const DB_PORTS = new Set([1433, 3306, 5432, 6379, 9200, 27017])

/** Résolution contrôlée : refuse les adresses internes hors mode laboratoire (même règle que les audits web). */
export async function resolveHost(host: string): Promise<string> {
  const h = host.replace(/^\[|\]$/g, '')
  if (!/^[a-z0-9.-]+$/i.test(h) && !net.isIP(h)) throw new Error("Nom d'hôte invalide")
  if (net.isIP(h)) {
    if (!config.allowPrivateTargets && isPrivateIp(h)) throw new Error('Adresse interne bloquée (protection SSRF) : activez le mode laboratoire pour les serveurs privés')
    return h
  }
  if (!config.allowPrivateTargets && /^(localhost|.*\.(local|localhost|internal|home\.arpa))$/i.test(h)) throw new Error("Nom d'hôte interne bloqué (protection SSRF)")
  const { address } = await dns.promises.lookup(h)
  if (!config.allowPrivateTargets && isPrivateIp(address)) throw new Error('Le nom résout vers une adresse interne (protection SSRF)')
  return address
}

export function probePort(ip: string, port: number, timeoutMs = 2500): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port })
    const done = (v: boolean) => { s.destroy(); resolve(v) }
    s.setTimeout(timeoutMs, () => done(false))
    s.once('connect', () => done(true))
    s.once('error', () => done(false))
  })
}

// ---------- Connexion SSH et exécution de commandes de lecture seule ----------
export function sshConnect(cfg: ConnectConfig, timeoutMs = 15000): Promise<Client> {
  return new Promise((resolve, reject) => {
    const c = new Client()
    const t = setTimeout(() => { c.end(); reject(new Error('Délai de connexion SSH dépassé')) }, timeoutMs)
    c.on('ready', () => { clearTimeout(t); resolve(c) })
    c.on('error', (e) => { clearTimeout(t); reject(e) })
    c.connect({ readyTimeout: timeoutMs, ...cfg })
  })
}
export function sshExec(c: Client, cmd: string, timeoutMs = 20000): Promise<string> {
  return new Promise((resolve) => {
    let out = ''
    const t = setTimeout(() => resolve(out + '\n[délai dépassé]'), timeoutMs)
    c.exec(cmd, (err, stream) => {
      if (err) { clearTimeout(t); return resolve(`[erreur: ${err.message}]`) }
      stream.on('data', (d: Buffer) => { if (out.length < 900000) out += d.toString('utf8') })
      stream.stderr.on('data', () => {})
      stream.on('close', () => { clearTimeout(t); resolve(out) })
    })
  })
}
export function credentialsFor(server: any): ConnectConfig {
  const secret = server.credential ? decrypt(server.credential) : ''
  const base: ConnectConfig = { port: server.port || 22, username: server.username || 'root' }
  if (server.authType === 'PASSWORD') return { ...base, password: secret }
  return { ...base, privateKey: secret, passphrase: server.passphrase ? decrypt(server.passphrase) : undefined }
}

// Commandes exécutées (lecture seule). Les variantes avec sudo -n n'aboutissent que si l'utilisateur dispose de sudo sans mot de passe.
export const CMDS: Record<string, string> = {
  os: 'cat /etc/os-release 2>/dev/null; echo "---"; uname -rs 2>/dev/null; echo "---"; cat /proc/uptime 2>/dev/null; echo "---"; hostname 2>/dev/null',
  updates: 'if command -v apt-get >/dev/null 2>&1; then apt-get -s upgrade 2>/dev/null | grep -c "^Inst"; apt-get -s upgrade 2>/dev/null | grep "^Inst" | grep -ci security; elif command -v dnf >/dev/null 2>&1; then dnf -q check-update 2>/dev/null | grep -c "^[a-zA-Z0-9]"; echo 0; elif command -v yum >/dev/null 2>&1; then yum -q check-update 2>/dev/null | grep -c "^[a-zA-Z0-9]"; echo 0; else echo NA; fi; echo "---"; test -f /var/run/reboot-required && echo reboot || echo noreboot',
  sshd: 'sshd -T 2>/dev/null || sudo -n sshd -T 2>/dev/null || cat /etc/ssh/sshd_config 2>/dev/null || echo NA',
  keys: 'for f in "$HOME/.ssh/authorized_keys" /root/.ssh/authorized_keys; do if [ -r "$f" ]; then echo "== $f"; ssh-keygen -lf "$f" 2>/dev/null; fi; done; echo END',
  firewall: 'if command -v ufw >/dev/null 2>&1; then echo "== ufw"; ufw status 2>/dev/null || sudo -n ufw status 2>/dev/null; fi; if command -v firewall-cmd >/dev/null 2>&1; then echo "== firewalld"; firewall-cmd --state 2>/dev/null; fi; if command -v nft >/dev/null 2>&1; then echo "== nft"; (nft list ruleset 2>/dev/null || sudo -n nft list ruleset 2>/dev/null) | head -40; fi; if command -v iptables >/dev/null 2>&1; then echo "== iptables"; (iptables -S 2>/dev/null || sudo -n iptables -S 2>/dev/null) | head -40; fi',
  listen: 'ss -tlnpH 2>/dev/null || ss -tln 2>/dev/null || netstat -tln 2>/dev/null || echo NA',
  users: 'awk -F: \'$3==0{print $1}\' /etc/passwd 2>/dev/null; echo "---"; (sudo -n awk -F: \'($2==""||$2=="!")&&$1!="root"{print $1}\' /etc/shadow 2>/dev/null || echo NA); echo "---"; (grep -rhs NOPASSWD /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -v "^#" | head -5)',
  hardening: 'systemctl is-active fail2ban 2>/dev/null || echo inactive; echo "---"; cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; echo "---"; timedatectl show -p NTPSynchronized 2>/dev/null; echo "---"; find /etc -xdev -type f -perm -0002 2>/dev/null | head -5; echo "---"; stat -c "%a %U" /etc/shadow 2>/dev/null; echo "---"; cat /proc/sys/kernel/randomize_va_space 2>/dev/null',
  resources: 'df -hP / 2>/dev/null | tail -1; echo "---"; free -m 2>/dev/null | awk \'/Mem:/{print $2, $7}\'; echo "---"; nproc 2>/dev/null; echo "---"; cat /proc/loadavg 2>/dev/null',
  docker: 'if command -v docker >/dev/null 2>&1; then docker ps --format "{{.Names}} {{.Ports}}" 2>/dev/null || echo NOPERM; else echo NA; fi; echo "---"; stat -c "%a" /var/run/docker.sock 2>/dev/null',
  logins: 'lastb -n 500 2>/dev/null | grep -c . || echo NA',
  // Journaux (lecture seule, fenêtre récente) : authentification SSH, accès web, bannissements, noyau
  logsAuth: '(tail -n 4000 /var/log/auth.log 2>/dev/null || tail -n 4000 /var/log/secure 2>/dev/null || journalctl -u ssh -u sshd -n 4000 --no-pager -o short-iso 2>/dev/null || sudo -n tail -n 4000 /var/log/auth.log 2>/dev/null || sudo -n journalctl -u ssh -u sshd -n 4000 --no-pager -o short-iso 2>/dev/null) | tail -n 4000',
  logsWeb: 'for f in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log /var/log/apache2/other_vhosts_access.log; do if [ -r "$f" ]; then echo "== $f"; tail -n 3000 "$f"; fi; done',
  logsBan: '(grep -c " Ban " /var/log/fail2ban.log 2>/dev/null || sudo -n grep -c " Ban " /var/log/fail2ban.log 2>/dev/null) || echo NA',
  logsKernel: '(dmesg 2>/dev/null || sudo -n dmesg 2>/dev/null || journalctl -k -n 400 --no-pager 2>/dev/null) | grep -iE "out of memory|oom-killer|segfault|syn flooding|possible syn|martian source" | tail -n 20',
}

// ---------- Analyse des journaux : vecteurs d'attaque observés et mesures ----------
const SCAN_PATHS = /(wp-login\.php|xmlrpc\.php|wp-admin|\/\.env|\/\.git|phpmyadmin|\/pma\/|\/adminer|\/cgi-bin\/|\/actuator|\/\.aws\/|\/vendor\/phpunit|\/shell|\/boaform|\/HNAP1|\/manager\/html|\/solr\/|\/console\/|\/\.ssh\/|wp-config|\/config\.php|\/backup|\/\.DS_Store|\/owa\/|\/autodiscover|\/telescope|\/debug\/default|\/_ignition|\/geoserver|\/struts)/i
const PAYLOADS: Array<[RegExp, string]> = [
  [/(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|(\s|%20|\+|')or(\s|%20|\+)+1=1|sleep\(\d|benchmark\(|information_schema|%27(\s|%20)*or|'--|%2527)/i, 'injection SQL'],
  [/(<script|%3cscript|javascript:|onerror=|onload=|alert\(|%3Csvg)/i, 'injection de script (XSS)'],
  [/(\.\.\/|\.\.%2f|%2e%2e%2f|\/etc\/passwd|\/proc\/self|\/windows\/win\.ini|boot\.ini)/i, 'traversée de répertoires'],
  [/(\$\{jndi:|%24%7bjndi)/i, 'exploitation Log4Shell'],
  [/(cmd=|exec=|;wget\s|;curl\s|\|\s*(wget|curl|nc|bash)|%7cwget|chmod\s\+x|\/bin\/sh|\/bin\/bash|base64_decode|eval\(|system\(|passthru\()/i, 'injection de commandes'],
  [/(\{\{.*\}\}|\$\{.*\}|%7b%7b)/i, 'injection de gabarit (SSTI)'],
  [/(php:\/\/|file:\/\/|data:text|expect:\/\/|gopher:\/\/)/i, 'inclusion de fichier / SSRF'],
]
const TOOL_UA = /(sqlmap|nikto|nmap|masscan|zgrab|zmap|dirbuster|gobuster|ffuf|wpscan|nuclei|acunetix|nessus|openvas|w3af|arachni|hydra|medusa|python-requests|python-urllib|go-http-client|libwww-perl|scrapy|httpx|burp|whatweb|wfuzz|feroxbuster|jaeles|xray)/i
const LOGIN_PATH = /(\/login|\/signin|\/connexion|wp-login|\/auth|\/session|\/oauth\/token|\/api\/login|\/user\/login|\/administrator)/i
const top = (m: Map<string, number>, n = 5) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => ({ key: k, n: v }))
const inc = (m: Map<string, number>, k: string, by = 1) => m.set(k, (m.get(k) ?? 0) + by)

/** Analyse des journaux : fonction pure. Produit les faits (statistiques), les constats et les mesures recommandées. */
export function analyzeLogs(out: Record<string, string>) {
  const findings: ServerFinding[] = [], checks: Check[] = [], measures: Array<{ priority: 'P1' | 'P2' | 'P3'; text: string }> = []
  const add = (severity: Severity, title: string, description: string, evidence: string, recommendation: string, cwe = '') => findings.push({ severity, title, description, evidence: evidence.slice(0, 600), recommendation, category: 'LOGS', cwe })
  const measure = (priority: 'P1' | 'P2' | 'P3', text: string) => { if (!measures.some((m) => m.text === text)) measures.push({ priority, text }) }
  const check = (group: string, name: string, status: Check['status'], detail = '') => checks.push({ group, name, status, detail: detail.slice(0, 500) })
  const logs: any = { sources: [] as string[] }

  // --- Authentification SSH ---
  const auth = out.logsAuth ?? ''
  if (auth.trim()) {
    logs.sources.push('authentification (auth.log / secure / journal sshd)')
    const failedByIp = new Map<string, number>(), invalidUsers = new Map<string, number>(), acceptedByIp = new Map<string, number>(), acceptedUsers = new Map<string, number>(), sudoBy = new Map<string, number>()
    let failed = 0, invalid = 0, accepted = 0, acceptedPwd = 0, preauth = 0, maxTries = 0
    for (const line of auth.split('\n')) {
      let m
      if ((m = /Failed password for (?:invalid user )?(\S+) from (\S+)/.exec(line))) { failed++; inc(failedByIp, m[2]) }
      else if ((m = /Invalid user (\S+) from (\S+)/.exec(line))) { invalid++; inc(invalidUsers, m[1]); inc(failedByIp, m[2]) }
      else if ((m = /Accepted (publickey|password|keyboard-interactive) for (\S+) from (\S+)/.exec(line))) { accepted++; if (m[1] !== 'publickey') acceptedPwd++; inc(acceptedByIp, m[3]); inc(acceptedUsers, m[2]) }
      else if (/Did not receive identification string|Connection closed by .* \[preauth\]|Received disconnect .* \[preauth\]/.test(line)) preauth++
      else if (/maximum authentication attempts exceeded/.test(line)) maxTries++
      else if ((m = /sudo:\s+(\S+) : .*COMMAND=/.exec(line))) inc(sudoBy, m[1])
    }
    const first = /^(\w{3}\s+\d+ [\d:]+|\d{4}-\d{2}-\d{2}T[\d:]+)/m.exec(auth)?.[1], last = [...auth.matchAll(/^(\w{3}\s+\d+ [\d:]+|\d{4}-\d{2}-\d{2}T[\d:]+)/gm)].pop()?.[1]
    logs.ssh = { lines: auth.split('\n').length, window: first && last ? `${first} → ${last}` : null, failed, invalid, accepted, acceptedPassword: acceptedPwd, preauth, maxTries, attackers: failedByIp.size, topAttackers: top(failedByIp, 8), topInvalidUsers: top(invalidUsers, 8), acceptedByIp: top(acceptedByIp, 8), acceptedUsers: top(acceptedUsers, 5), sudoUsers: top(sudoBy, 5) }
    if (failed + invalid >= 200 || failedByIp.size >= 20) { check('Journaux', 'Pression de force brute SSH', 'FAIL', `${failed + invalid} échecs depuis ${failedByIp.size} adresse(s)`); add(failed + invalid >= 1000 ? 'HIGH' : 'MEDIUM', `Force brute SSH en cours : ${failed + invalid} tentatives échouées depuis ${failedByIp.size} adresse(s)`, 'Les journaux montrent des tentatives répétées de connexion avec des mots de passe ou des comptes inexistants. Vecteur : devinette d\'identifiants ; réussite probable si un compte a un mot de passe faible.', `Principales sources : ${top(failedByIp, 5).map((x) => `${x.key} (${x.n})`).join(', ')}${invalidUsers.size ? ` — comptes testés : ${top(invalidUsers, 5).map((x) => x.key).join(', ')}` : ''}`, 'Désactiver l\'authentification par mot de passe, activer fail2ban, restreindre SSH par pare-feu aux adresses de l\'équipe ou derrière un VPN, changer le port d\'écoute pour réduire le bruit.', 'CWE-307'); measure('P1', 'Désactiver l\'authentification SSH par mot de passe (PasswordAuthentication no) et n\'autoriser que les clés.'); measure('P1', 'Activer fail2ban (jail sshd, bantime 1 h, maxretry 5) ou restreindre le port SSH aux adresses de confiance par pare-feu / VPN.') }
    else check('Journaux', 'Pression de force brute SSH', failed + invalid ? 'INFO' : 'PASS', `${failed + invalid} échec(s) depuis ${failedByIp.size} adresse(s)`)
    if (acceptedPwd > 0) { add('MEDIUM', `${acceptedPwd} connexion(s) SSH acceptée(s) par mot de passe`, 'Des sessions ont été ouvertes avec un mot de passe : ces comptes sont exposés à la force brute observée.', `Comptes : ${top(acceptedUsers, 5).map((x) => `${x.key} (${x.n})`).join(', ')}`, 'Déployer des clés pour ces comptes puis désactiver les mots de passe.', 'CWE-287'); measure('P1', 'Déployer des clés SSH pour les comptes qui se connectent encore par mot de passe.') }
    if (acceptedByIp.size >= 6) { add('LOW', `Connexions SSH acceptées depuis ${acceptedByIp.size} adresses différentes`, 'Un nombre élevé d\'origines de connexion complique la détection d\'un accès illégitime.', top(acceptedByIp, 6).map((x) => `${x.key} (${x.n})`).join(', '), 'Vérifier que chaque adresse correspond à une personne ou un automate connu ; centraliser l\'accès via un bastion.', 'CWE-284'); measure('P2', 'Passer en revue les adresses d\'origine des connexions SSH acceptées et confirmer qu\'elles sont toutes légitimes.') }
    if (maxTries > 0 || preauth >= 100) check('Journaux', 'Balayage SSH automatisé', 'INFO', `${preauth} connexion(s) sans authentification, ${maxTries} dépassement(s) de tentatives`)
    if (sudoBy.size) check('Journaux', 'Utilisation de sudo', 'INFO', top(sudoBy, 5).map((x) => `${x.key} (${x.n})`).join(', '))
  } else check('Journaux', 'Journal d\'authentification', 'SKIP', 'auth.log / secure / journal sshd illisibles (sudo requis)')

  // --- Accès web ---
  const web = out.logsWeb ?? ''
  if (web.trim()) {
    const files = [...web.matchAll(/^== (\S+)/gm)].map((m) => m[1])
    logs.sources.push(...files.map((f) => `web (${f})`))
    const byIp = new Map<string, number>(), errByIp = new Map<string, number>(), scanByIp = new Map<string, number>(), paths = new Map<string, number>(), payloadKinds = new Map<string, number>(), payloadIps = new Map<string, number>(), tools = new Map<string, number>(), loginByIp = new Map<string, number>(), status = { s2: 0, s3: 0, s4: 0, s5: 0 }
    let requests = 0, scans = 0, payloads = 0, loginPosts = 0
    for (const line of web.split('\n')) {
      const m = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^" ]*)[^"]*" (\d{3}) \S+(?: "([^"]*)" "([^"]*)")?/.exec(line)
      if (!m) continue
      requests++
      const [, ip, , method, url, code, , ua = ''] = m
      inc(byIp, ip)
      const c = parseInt(code, 10)
      if (c >= 500) status.s5++; else if (c >= 400) { status.s4++; inc(errByIp, ip) } else if (c >= 300) status.s3++; else status.s2++
      if (SCAN_PATHS.test(url)) { scans++; inc(scanByIp, ip); inc(paths, url.split('?')[0].slice(0, 60)) }
      const decoded = (() => { try { return decodeURIComponent(url) } catch { return url } })()
      for (const [re, kind] of PAYLOADS) if (re.test(url) || re.test(decoded)) { payloads++; inc(payloadKinds, kind); inc(payloadIps, ip); break }
      const t = TOOL_UA.exec(ua)?.[1]
      if (t) inc(tools, t.toLowerCase())
      if (method === 'POST' && LOGIN_PATH.test(url)) { loginPosts++; inc(loginByIp, ip) }
    }
    const burst = top(byIp, 1)[0]
    logs.web = { files, requests, status, uniqueIps: byIp.size, topIps: top(byIp, 8), scans, topScanIps: top(scanByIp, 6), topScanPaths: top(paths, 10), payloads, payloadKinds: top(payloadKinds, 8), topPayloadIps: top(payloadIps, 6), tools: top(tools, 8), loginPosts, topLoginIps: top(loginByIp, 6) }
    if (payloads > 0) { check('Journaux', 'Tentatives d\'injection dans les requêtes', 'FAIL', `${payloads} requête(s) : ${top(payloadKinds, 4).map((x) => `${x.key} (${x.n})`).join(', ')}`); add(payloads >= 50 ? 'HIGH' : 'MEDIUM', `${payloads} requête(s) contenant des charges d\'attaque (${top(payloadKinds, 3).map((x) => x.key).join(', ')})`, 'Des requêtes HTTP transportent des motifs d\'injection SQL, de script, de traversée de répertoires ou de commandes. Vecteur : exploitation des entrées de l\'application ; critique si une entrée n\'est pas validée.', `Sources : ${top(payloadIps, 5).map((x) => `${x.key} (${x.n})`).join(', ')} — types : ${top(payloadKinds, 5).map((x) => `${x.key} (${x.n})`).join(', ')}`, 'Vérifier que l\'application valide et échappe ses entrées (requêtes préparées, échappement HTML), déployer un pare-feu applicatif (WAF : ModSecurity + règles OWASP CRS, ou WAF du CDN) et bloquer les sources récidivistes.', 'CWE-20'); measure('P1', 'Lancer un audit web approfondi de l\'application ciblée et corriger toute entrée non validée (requêtes préparées, échappement).'); measure('P2', 'Déployer un pare-feu applicatif (ModSecurity + OWASP CRS, ou WAF du CDN) et bannir automatiquement les adresses émettant des charges d\'attaque.') }
    else check('Journaux', 'Tentatives d\'injection dans les requêtes', requests ? 'PASS' : 'SKIP', requests ? 'aucun motif d\'injection' : 'aucune requête lue')
    if (scans > 0) { check('Journaux', 'Balayage de chemins sensibles', scans >= 20 ? 'FAIL' : 'INFO', `${scans} requête(s) vers ${paths.size} chemin(s)`); if (scans >= 20) { add('MEDIUM', `Balayage de chemins sensibles : ${scans} requêtes vers ${paths.size} chemins`, 'Des robots recherchent des fichiers de configuration, des consoles d\'administration ou des composants connus (WordPress, phpMyAdmin, .env, .git). Vecteur : découverte d\'un fichier exposé ou d\'un composant vulnérable.', `Chemins : ${top(paths, 6).map((x) => `${x.key} (${x.n})`).join(', ')} — sources : ${top(scanByIp, 4).map((x) => x.key).join(', ')}`, 'S\'assurer qu\'aucun de ces chemins n\'existe réellement (voir l\'audit web : fichiers exposés), renvoyer 404 sans détail, limiter le débit par adresse et bannir les sources de balayage.', 'CWE-200'); measure('P2', 'Vérifier que les chemins balayés (fichiers de configuration, consoles d\'administration) ne sont pas réellement accessibles ; limiter le débit et bannir les sources de balayage.') } }
    if (tools.size > 0) { const t = top(tools, 5); check('Journaux', 'Outils d\'analyse automatisée', 'FAIL', t.map((x) => `${x.key} (${x.n})`).join(', ')); add(/sqlmap|nikto|acunetix|nessus|nuclei|wpscan|hydra|medusa/.test(t.map((x) => x.key).join(' ')) ? 'MEDIUM' : 'LOW', `Outils d\'attaque ou de balayage identifiés : ${t.slice(0, 3).map((x) => x.key).join(', ')}`, 'Des agents utilisateur d\'outils d\'audit offensif ou de balayage massif apparaissent dans les journaux. Vecteur : reconnaissance automatisée préalable à une exploitation.', t.map((x) => `${x.key} : ${x.n} requête(s)`).join(', '), 'Bloquer ces agents au niveau du serveur web ou du WAF, limiter le débit, surveiller les sources.', 'CWE-200'); measure('P2', 'Bloquer les agents utilisateur d\'outils de balayage (sqlmap, nikto, nuclei, wpscan…) et limiter le débit par adresse.') }
    if (loginPosts >= 100 || (top(loginByIp, 1)[0]?.n ?? 0) >= 30) { check('Journaux', 'Tentatives de connexion web massives', 'FAIL', `${loginPosts} POST vers des pages de connexion`); add('HIGH', `Tentatives de connexion web massives : ${loginPosts} requêtes POST`, 'Vecteur : bourrage d\'identifiants (credential stuffing) ou force brute sur le formulaire de connexion de l\'application.', `Sources : ${top(loginByIp, 5).map((x) => `${x.key} (${x.n})`).join(', ')}`, 'Limiter les tentatives par compte et par adresse, ajouter un CAPTCHA ou un défi après quelques échecs, activer la double authentification, alerter les utilisateurs concernés.', 'CWE-307'); measure('P1', 'Limiter les tentatives de connexion de l\'application (par compte et par adresse), ajouter un défi après échecs et activer la double authentification.') }
    if (burst && burst.n >= 2000 && burst.n / Math.max(1, requests) > 0.3) { add('MEDIUM', `Rafale de requêtes depuis une seule adresse (${burst.n} requêtes, ${Math.round((burst.n / requests) * 100)} % du trafic)`, 'Une adresse concentre une part anormale du trafic : extraction de contenu, balayage ou déni de service applicatif.', `${burst.key} : ${burst.n} requêtes sur ${requests}`, 'Limiter le débit par adresse (limit_req pour nginx, mod_evasive pour Apache) et bannir les abus.', 'CWE-770'); measure('P2', 'Limiter le débit par adresse sur le serveur web (limit_req / mod_evasive) pour contenir les rafales.') }
    if (status.s5 >= 50 && status.s5 / Math.max(1, requests) > 0.02) { add('LOW', `${status.s5} erreurs serveur (5xx) dans la fenêtre analysée`, 'Des erreurs serveur répétées peuvent révéler une exploitation en cours, une surcharge ou un composant défaillant.', `${status.s5} réponses 5xx sur ${requests} requêtes`, 'Analyser les journaux d\'erreur du serveur web et de l\'application pour la période concernée.', 'CWE-755'); measure('P3', 'Examiner les journaux d\'erreur (5xx) de l\'application pour la période analysée.') }
    check('Journaux', 'Trafic web analysé', 'INFO', `${requests} requêtes, ${byIp.size} adresses, ${status.s4} réponses 4xx, ${status.s5} réponses 5xx`)
  } else check('Journaux', 'Journaux d\'accès web', 'SKIP', 'aucun journal nginx/Apache lisible')

  // --- fail2ban et noyau ---
  const bans = parseInt(out.logsBan ?? '', 10)
  if (!isNaN(bans)) { logs.bans = bans; check('Journaux', 'Bannissements fail2ban', 'INFO', `${bans} bannissement(s) dans le journal`) }
  const kern = (out.logsKernel ?? '').trim()
  if (kern) {
    logs.kernel = kern.split('\n').slice(0, 10)
    if (/syn flooding|possible syn/i.test(kern)) { add('HIGH', 'Inondation SYN détectée par le noyau', 'Le noyau signale des rafales de connexions semi-ouvertes : déni de service réseau en cours ou passé.', kern.split('\n').find((l) => /syn/i.test(l))?.slice(0, 200) ?? '', 'Activer les SYN cookies (net.ipv4.tcp_syncookies=1), placer le serveur derrière un service anti-DDoS ou un répartiteur.', 'CWE-400'); measure('P1', 'Activer les SYN cookies et envisager une protection anti-DDoS en amont (CDN, répartiteur).') }
    if (/out of memory|oom-killer/i.test(kern)) { add('MEDIUM', 'Processus tués par manque de mémoire (OOM)', 'Le noyau a tué des processus faute de mémoire : instabilité et déni de service possibles.', kern.split('\n').find((l) => /oom|out of memory/i.test(l))?.slice(0, 200) ?? '', 'Dimensionner la mémoire, limiter les processus gourmands, surveiller.', 'CWE-400'); measure('P3', 'Dimensionner la mémoire ou limiter les processus responsables des épisodes OOM.') }
    if (/segfault/i.test(kern)) add('LOW', 'Erreurs de segmentation enregistrées', 'Des programmes se terminent anormalement : bogue ou tentative d\'exploitation d\'une faille mémoire.', kern.split('\n').find((l) => /segfault/i.test(l))?.slice(0, 200) ?? '', 'Identifier le programme concerné et le mettre à jour.', 'CWE-119')
  }
  // Mesures générales si des attaques sont observées
  if (findings.some((f) => f.severity === 'HIGH' || f.severity === 'CRITICAL')) measure('P2', 'Centraliser les journaux (rsyslog, Loki ou un SIEM) et définir des alertes sur les échecs d\'authentification et les motifs d\'injection.')
  const order = { P1: 0, P2: 1, P3: 2 }
  measures.sort((a, b) => order[a.priority] - order[b.priority])
  logs.measures = measures
  return { findings, checks, logs }
}

const EOL: Array<{ re: RegExp; test: (v: string) => boolean; label: string }> = [
  { re: /^ubuntu$/i, test: (v) => parseFloat(v) < 22.04, label: 'Ubuntu antérieur à 22.04 : fin de support standard' },
  { re: /^debian$/i, test: (v) => parseInt(v, 10) <= 11, label: 'Debian 11 et antérieurs : fin de support' },
  { re: /^centos$/i, test: () => true, label: 'CentOS Linux : fin de vie (migrer vers AlmaLinux, Rocky ou RHEL)' },
  { re: /^rhel$/i, test: (v) => parseInt(v, 10) <= 7, label: 'RHEL 7 et antérieurs : fin de support' },
  { re: /^(almalinux|rocky)$/i, test: (v) => parseInt(v, 10) < 8, label: 'version en fin de support' },
  { re: /^alpine$/i, test: (v) => parseFloat(v) < 3.19, label: 'Alpine antérieur à 3.19 : fin de support' },
]

const split = (s: string) => s.split(/\n---\n?/).map((x) => x.trim())

/** Analyse des sorties de commandes : contrôles, constats et faits. Fonction pure (testable sans serveur). */
export function analyze(out: Record<string, string>, exposure: Array<{ port: number; name: string; open: boolean; risky: boolean }>) {
  const checks: Check[] = [], findings: ServerFinding[] = [], facts: Record<string, any> = {}
  const add = (severity: Severity, title: string, description: string, evidence: string, recommendation: string, category: string, cwe = '') => findings.push({ severity, title, description, evidence: evidence.slice(0, 600), recommendation, category, cwe })
  const check = (group: string, name: string, status: Check['status'], detail = '') => checks.push({ group, name, status, detail: detail.slice(0, 500) })

  // --- Système ---
  const [osRel = '', kernel = '', uptime = '', host = ''] = split(out.os ?? '')
  const osId = /^ID=["']?([^"'\n]+)/m.exec(osRel)?.[1] ?? ''
  const osVer = /^VERSION_ID=["']?([^"'\n]+)/m.exec(osRel)?.[1] ?? ''
  const osName = /^PRETTY_NAME=["']?([^"'\n]+)/m.exec(osRel)?.[1] ?? (osId ? `${osId} ${osVer}` : 'inconnu')
  facts.os = osName; facts.kernel = kernel; facts.hostname = host
  facts.uptimeDays = uptime ? Math.round(parseFloat(uptime) / 86400) : null
  if (osId) {
    const e = EOL.find((x) => x.re.test(osId))
    if (e && osVer && e.test(osVer)) { check('Système', 'Version du système maintenue', 'FAIL', osName); add('HIGH', `Système en fin de support : ${osName}`, `${e.label}. Les failles découvertes ne sont plus corrigées.`, `PRETTY_NAME=${osName}`, 'Mettre à niveau vers une version maintenue du système, après sauvegarde.', 'SYSTEM', 'CWE-1104') }
    else check('Système', 'Version du système maintenue', 'PASS', osName)
  } else check('Système', 'Version du système', 'SKIP', '/etc/os-release illisible')
  if (facts.uptimeDays != null && facts.uptimeDays > 180) { check('Système', 'Redémarrage récent (noyau à jour)', 'FAIL', `${facts.uptimeDays} jours sans redémarrage`); add('LOW', `Serveur sans redémarrage depuis ${facts.uptimeDays} jours`, 'Un noyau mis à jour ne prend effet qu\'après redémarrage : les correctifs noyau ne sont probablement pas appliqués.', `uptime : ${facts.uptimeDays} jours`, 'Planifier un redémarrage après les mises à jour du noyau (ou utiliser le live patching).', 'UPDATES', 'CWE-1104') }

  // --- Mises à jour ---
  const [upd = '', reboot = ''] = split(out.updates ?? '')
  const lines = upd.split('\n').map((x) => x.trim()).filter(Boolean)
  if (lines[0] === 'NA' || !lines.length) check('Mises à jour', 'Mises à jour en attente', 'SKIP', 'Gestionnaire de paquets non reconnu')
  else {
    const n = parseInt(lines[0], 10) || 0, sec = parseInt(lines[1] ?? '0', 10) || 0
    facts.pendingUpdates = n; facts.securityUpdates = sec
    if (n === 0) check('Mises à jour', 'Mises à jour en attente', 'PASS', 'Système à jour')
    else { check('Mises à jour', 'Mises à jour en attente', 'FAIL', `${n} paquet(s) à mettre à jour${sec ? `, dont ${sec} de sécurité` : ''}`); add(sec > 0 || n > 50 ? 'HIGH' : 'MEDIUM', `${n} mise(s) à jour en attente${sec ? ` dont ${sec} de sécurité` : ''}`, 'Des correctifs publiés ne sont pas installés : les vulnérabilités correspondantes sont connues publiquement.', `apt/dnf : ${n} paquet(s), ${sec} de sécurité`, 'Appliquer les mises à jour (apt upgrade / dnf upgrade) et activer les mises à jour automatiques de sécurité.', 'UPDATES', 'CWE-1104') }
  }
  if (/reboot$/.test(reboot) && !/noreboot/.test(reboot)) { check('Mises à jour', 'Redémarrage requis', 'FAIL', '/var/run/reboot-required présent'); add('LOW', 'Redémarrage requis après mise à jour', 'Des mises à jour installées (noyau, bibliothèques critiques) ne seront effectives qu\'après redémarrage.', '/var/run/reboot-required', 'Planifier le redémarrage.', 'UPDATES') } else check('Mises à jour', 'Redémarrage requis', 'PASS')

  // --- SSH ---
  const sshd = (out.sshd ?? '').trim()
  if (!sshd || sshd === 'NA') check('SSH', 'Configuration du service SSH', 'SKIP', 'sshd -T et sshd_config inaccessibles (droits insuffisants)')
  else {
    const opt = (k: string) => { const m = new RegExp(`^\\s*${k}\\s+(\\S+)`, 'im').exec(sshd); return m?.[1]?.toLowerCase() ?? null }
    const root = opt('permitrootlogin'), pwd = opt('passwordauthentication'), empty = opt('permitemptypasswords'), x11 = opt('x11forwarding'), tries = opt('maxauthtries'), port = opt('port'), proto = opt('protocol'), pubkey = opt('pubkeyauthentication')
    facts.ssh = { permitRootLogin: root, passwordAuthentication: pwd, port }
    if (root === 'yes') { check('SSH', 'Connexion root directe interdite', 'FAIL', 'PermitRootLogin yes'); add('HIGH', 'Connexion SSH directe en root autorisée', 'Le compte root est accessible directement par SSH : une seule information à deviner, aucune traçabilité par utilisateur.', 'PermitRootLogin yes', 'Définir PermitRootLogin no (ou prohibit-password) et utiliser un compte nominatif avec sudo.', 'SSH', 'CWE-250') }
    else check('SSH', 'Connexion root directe interdite', root ? 'PASS' : 'INFO', root ? `PermitRootLogin ${root}` : 'non défini (valeur par défaut)')
    if (pwd === 'yes' || (pwd === null && !/passwordauthentication/i.test(sshd))) { check('SSH', 'Authentification par mot de passe désactivée', 'FAIL', `PasswordAuthentication ${pwd ?? 'yes (défaut)'}`); add(root === 'yes' ? 'HIGH' : 'MEDIUM', 'Authentification SSH par mot de passe active', 'Les mots de passe sont exposés aux attaques par force brute et aux fuites ; les clés sont la norme.', `PasswordAuthentication ${pwd ?? 'yes (défaut)'}`, 'Déployer des clés pour tous les comptes puis définir PasswordAuthentication no.', 'SSH', 'CWE-287') }
    else check('SSH', 'Authentification par mot de passe désactivée', 'PASS', `PasswordAuthentication ${pwd}`)
    if (empty === 'yes') { check('SSH', 'Mots de passe vides refusés', 'FAIL', 'PermitEmptyPasswords yes'); add('CRITICAL', 'Mots de passe vides acceptés par SSH', 'Un compte sans mot de passe peut se connecter.', 'PermitEmptyPasswords yes', 'Définir PermitEmptyPasswords no.', 'SSH', 'CWE-258') } else check('SSH', 'Mots de passe vides refusés', 'PASS')
    if (proto && proto.includes('1')) add('CRITICAL', 'Protocole SSH 1 activé', 'SSH 1 est cassé cryptographiquement.', `Protocol ${proto}`, 'Retirer Protocol 1 ; n\'utiliser que SSH 2.', 'SSH', 'CWE-327')
    if (x11 === 'yes') { check('SSH', 'Redirection X11 désactivée', 'FAIL', 'X11Forwarding yes'); add('LOW', 'Redirection X11 activée', 'Surface inutile sur un serveur sans interface graphique.', 'X11Forwarding yes', 'Définir X11Forwarding no.', 'SSH', 'CWE-16') } else check('SSH', 'Redirection X11 désactivée', 'PASS')
    if (tries && parseInt(tries, 10) > 6) { check('SSH', 'Nombre de tentatives limité', 'FAIL', `MaxAuthTries ${tries}`); add('LOW', `MaxAuthTries élevé (${tries})`, 'Facilite les tentatives répétées sur une même connexion.', `MaxAuthTries ${tries}`, 'Définir MaxAuthTries 3 ou 4.', 'SSH', 'CWE-307') } else check('SSH', 'Nombre de tentatives limité', 'PASS', tries ? `MaxAuthTries ${tries}` : 'défaut (6)')
    if (pubkey === 'no') add('MEDIUM', 'Authentification par clé désactivée', 'PubkeyAuthentication no force l\'usage des mots de passe.', 'PubkeyAuthentication no', 'Réactiver l\'authentification par clé.', 'SSH', 'CWE-287')
    check('SSH', 'Port d\'écoute', 'INFO', port ? `Port ${port}` : 'Port 22 (défaut)')
  }
  // Clés autorisées
  const keysOut = out.keys ?? ''
  const keyLines = keysOut.split('\n').filter((l) => /^\d+\s+SHA256:/.test(l.trim()) || /^\d+\s+[0-9a-f:]{47}/.test(l.trim()))
  facts.authorizedKeys = keyLines.length
  const weak = keyLines.filter((l) => /\(DSA\)/i.test(l) || (/\(RSA\)/i.test(l) && parseInt(l, 10) < 2048))
  if (weak.length) { check('SSH', 'Clés autorisées robustes', 'FAIL', weak.slice(0, 3).join(' | ')); add('HIGH', `${weak.length} clé(s) SSH autorisée(s) faible(s)`, 'Des clés DSA ou RSA de moins de 2048 bits figurent dans authorized_keys : elles sont cassables ou dépréciées.', weak.slice(0, 3).map((l) => l.replace(/SHA256:\S+/, 'SHA256:…')).join('\n'), 'Remplacer par des clés ed25519 (ou RSA 3072+) et retirer les anciennes.', 'SSH', 'CWE-326') }
  else check('SSH', 'Clés autorisées robustes', keyLines.length ? 'PASS' : 'INFO', keyLines.length ? `${keyLines.length} clé(s) autorisée(s)` : 'aucune clé lisible')
  if (keyLines.length > 15) add('INFO', `${keyLines.length} clés SSH autorisées`, 'Un grand nombre de clés rend difficile le suivi des accès.', `${keyLines.length} entrées dans authorized_keys`, 'Faire l\'inventaire des clés, retirer celles des personnes parties, préférer un bastion ou des certificats SSH.', 'SSH', 'CWE-284')

  // --- Pare-feu ---
  const fw = out.firewall ?? ''
  const ufwActive = /Status:\s*active/i.test(fw), fwdRunning = /\brunning\b/i.test(fw), nftRules = /chain .*\{[\s\S]*(drop|reject)/i.test(fw), iptRules = /-A INPUT .*(DROP|REJECT)|-P INPUT DROP/i.test(fw)
  if (ufwActive || fwdRunning || nftRules || iptRules) check('Réseau', 'Pare-feu actif', 'PASS', ufwActive ? 'ufw actif' : fwdRunning ? 'firewalld actif' : 'règles nftables/iptables présentes')
  else if (!fw.trim()) check('Réseau', 'Pare-feu actif', 'SKIP', 'Aucun outil de pare-feu lisible (droits insuffisants ?)')
  else { check('Réseau', 'Pare-feu actif', 'FAIL', 'Aucune règle de filtrage détectée'); add('MEDIUM', 'Aucun pare-feu actif détecté', 'Tous les services en écoute sont joignables depuis Internet.', fw.trim().slice(0, 200), 'Activer ufw ou firewalld : tout refuser en entrée sauf SSH, HTTP et HTTPS.', 'NETWORK', 'CWE-284') }

  // --- Services en écoute ---
  const listen = out.listen ?? ''
  const listening: Array<{ addr: string; port: number; proc: string }> = []
  for (const l of listen.split('\n')) {
    const m = /(?:^|\s)(\*|0\.0\.0\.0|\[::\]|::|127\.0\.0\.1|\[::1\]|[0-9a-f:.]+):(\d+)\s/.exec(l + ' ')
    if (!m) continue
    listening.push({ addr: m[1], port: parseInt(m[2], 10), proc: /users:\(\("([^"]+)"/.exec(l)?.[1] ?? '' })
  }
  facts.listening = listening.slice(0, 40)
  const publicDb = listening.filter((x) => DB_PORTS.has(x.port) && /^(\*|0\.0\.0\.0|\[::\]|::)$/.test(x.addr))
  if (publicDb.length) { check('Réseau', 'Bases de données liées à localhost', 'FAIL', publicDb.map((x) => `${x.addr}:${x.port}`).join(', ')); add('HIGH', 'Base de données ou cache en écoute sur toutes les interfaces', 'MySQL, PostgreSQL, Redis, MongoDB ou Elasticsearch écoutent sur 0.0.0.0 : accessibles depuis le réseau si le pare-feu ne filtre pas.', publicDb.map((x) => `${x.addr}:${x.port} ${x.proc}`).join('\n'), 'Lier ces services à 127.0.0.1 (bind-address) ou filtrer leurs ports par pare-feu ; activer l\'authentification.', 'NETWORK', 'CWE-284') }
  else check('Réseau', 'Bases de données liées à localhost', listening.length ? 'PASS' : 'SKIP', listening.length ? `${listening.length} service(s) en écoute` : 'ss/netstat indisponible')

  // --- Exposition depuis Internet ---
  const openRisky = exposure.filter((e) => e.open && e.risky)
  facts.openPorts = exposure.filter((e) => e.open).map((e) => `${e.port} (${e.name})`)
  for (const e of openRisky) add(DB_PORTS.has(e.port) ? 'CRITICAL' : 'HIGH', `Service ${e.name} joignable depuis Internet (port ${e.port})`, `Le port ${e.port} accepte les connexions depuis la plateforme (réseau public) : ${DB_PORTS.has(e.port) ? 'une base de données exposée est une cible privilégiée (force brute, exploitation de versions anciennes).' : 'ce protocole d\'administration ou de partage ne doit pas être exposé publiquement.'}`, `Connexion TCP acceptée sur ${e.port}/tcp`, 'Fermer le port par pare-feu ou restreindre aux adresses de confiance ; passer par un VPN ou un bastion SSH.', 'EXPOSURE', 'CWE-284')
  check('Exposition', 'Services sensibles non joignables depuis Internet', openRisky.length ? 'FAIL' : 'PASS', openRisky.length ? openRisky.map((e) => `${e.port} ${e.name}`).join(', ') : `${exposure.filter((e) => e.open).length} port(s) ouvert(s) : ${facts.openPorts.join(', ') || 'aucun'}`)

  // --- Comptes ---
  const [uid0 = '', empty = '', nopasswd = ''] = split(out.users ?? '')
  const roots = uid0.split('\n').map((x) => x.trim()).filter(Boolean)
  if (roots.length > 1) { check('Comptes', 'Un seul compte UID 0', 'FAIL', roots.join(', ')); add('HIGH', `${roots.length} comptes avec UID 0`, 'Plusieurs comptes disposent des droits root sans passer par sudo.', roots.join(', '), 'Ne conserver que root en UID 0 ; utiliser sudo pour les autres.', 'ACCOUNTS', 'CWE-250') } else check('Comptes', 'Un seul compte UID 0', roots.length ? 'PASS' : 'SKIP')
  const empties = empty.split('\n').map((x) => x.trim()).filter((x) => x && x !== 'NA')
  if (empty.trim() === 'NA') check('Comptes', 'Aucun compte sans mot de passe', 'SKIP', '/etc/shadow illisible (sudo requis)')
  else if (empties.length) { check('Comptes', 'Aucun compte sans mot de passe', 'FAIL', empties.join(', ')); add('CRITICAL', `${empties.length} compte(s) sans mot de passe`, 'Des comptes locaux n\'ont pas de mot de passe défini.', empties.join(', '), 'Définir un mot de passe ou verrouiller ces comptes (passwd -l).', 'ACCOUNTS', 'CWE-258') } else check('Comptes', 'Aucun compte sans mot de passe', 'PASS')
  if (nopasswd.trim()) { check('Comptes', 'sudo avec mot de passe', 'FAIL', nopasswd.trim().slice(0, 160)); add('MEDIUM', 'sudo sans mot de passe (NOPASSWD)', 'Un compte compromis obtient root sans second facteur.', nopasswd.trim().slice(0, 200), 'Retirer NOPASSWD sauf pour des commandes précises d\'automatisation.', 'ACCOUNTS', 'CWE-250') } else check('Comptes', 'sudo avec mot de passe', 'PASS')

  // --- Durcissement ---
  const [f2b = '', auto = '', ntp = '', ww = '', shadowPerm = '', aslr = ''] = split(out.hardening ?? '')
  if (/^active/.test(f2b.trim())) check('Durcissement', 'Protection contre la force brute (fail2ban)', 'PASS')
  else { check('Durcissement', 'Protection contre la force brute (fail2ban)', 'FAIL', f2b.trim() || 'inactif'); add('LOW', 'Aucune protection anti-force brute SSH active', 'fail2ban (ou équivalent) n\'est pas actif : les tentatives répétées ne sont pas bloquées.', `fail2ban : ${f2b.trim() || 'absent'}`, 'Installer et activer fail2ban (jail sshd) ou limiter par pare-feu.', 'HARDENING', 'CWE-307') }
  if (/Unattended-Upgrade\s+"1"/i.test(auto)) check('Durcissement', 'Mises à jour automatiques de sécurité', 'PASS')
  else if (osId === 'ubuntu' || osId === 'debian') { check('Durcissement', 'Mises à jour automatiques de sécurité', 'FAIL', auto.trim() || 'non configurées'); add('LOW', 'Mises à jour automatiques de sécurité non activées', 'Les correctifs de sécurité dépendent d\'une intervention manuelle.', auto.trim() || '20auto-upgrades absent', 'Installer unattended-upgrades et activer Unattended-Upgrade "1".', 'UPDATES', 'CWE-1104') }
  else check('Durcissement', 'Mises à jour automatiques de sécurité', 'INFO', 'non évaluable sur cette distribution')
  if (/NTPSynchronized=yes/i.test(ntp)) check('Durcissement', 'Horloge synchronisée (NTP)', 'PASS')
  else if (ntp.trim()) { check('Durcissement', 'Horloge synchronisée (NTP)', 'FAIL', ntp.trim()); add('INFO', 'Horloge non synchronisée', 'Journaux et certificats dépendent d\'une heure exacte.', ntp.trim(), 'Activer systemd-timesyncd ou chrony.', 'HARDENING') }
  if (ww.trim()) { check('Durcissement', 'Aucun fichier de configuration modifiable par tous', 'FAIL', ww.trim().slice(0, 200)); add('HIGH', 'Fichiers de /etc modifiables par tous', 'Un utilisateur quelconque peut modifier la configuration système.', ww.trim().slice(0, 300), 'Corriger les permissions (chmod o-w) et rechercher l\'origine.', 'HARDENING', 'CWE-732') } else check('Durcissement', 'Aucun fichier de configuration modifiable par tous', 'PASS')
  if (shadowPerm.trim() && !/^(640|600|400|000) root$/.test(shadowPerm.trim())) { check('Durcissement', 'Permissions de /etc/shadow', 'FAIL', shadowPerm.trim()); add('HIGH', 'Permissions de /etc/shadow trop ouvertes', 'Les empreintes de mots de passe sont lisibles par d\'autres comptes.', shadowPerm.trim(), 'chmod 640 /etc/shadow ; chown root:shadow /etc/shadow', 'HARDENING', 'CWE-732') } else if (shadowPerm.trim()) check('Durcissement', 'Permissions de /etc/shadow', 'PASS', shadowPerm.trim())
  if (aslr.trim() && aslr.trim() !== '2') { check('Durcissement', 'ASLR complet', 'FAIL', `randomize_va_space=${aslr.trim()}`); add('MEDIUM', 'ASLR partiellement ou non activé', 'La randomisation mémoire limite l\'exploitation des failles natives.', `kernel.randomize_va_space = ${aslr.trim()}`, 'sysctl -w kernel.randomize_va_space=2 (et le rendre persistant).', 'HARDENING', 'CWE-16') } else if (aslr.trim()) check('Durcissement', 'ASLR complet', 'PASS')

  // --- Ressources ---
  const [disk = '', mem = '', nproc = '', load = ''] = split(out.resources ?? '')
  const diskPct = parseInt(/(\d+)%/.exec(disk)?.[1] ?? '', 10)
  if (!isNaN(diskPct)) { facts.diskUsedPct = diskPct; if (diskPct >= 90) { check('Ressources', 'Espace disque racine', 'FAIL', `${diskPct} % utilisé`); add(diskPct >= 95 ? 'HIGH' : 'MEDIUM', `Disque racine rempli à ${diskPct} %`, 'Un disque plein provoque des pannes de service et bloque les journaux de sécurité.', disk.trim(), 'Libérer de l\'espace (journaux, caches) ou agrandir le volume ; mettre une alerte.', 'RESOURCES') } else check('Ressources', 'Espace disque racine', 'PASS', `${diskPct} % utilisé`) }
  const [memTotal, memAvail] = mem.trim().split(/\s+/).map(Number)
  if (memTotal) { facts.memoryMb = memTotal; facts.memoryAvailableMb = memAvail; if (memAvail / memTotal < 0.1) add('INFO', 'Mémoire disponible faible', `${memAvail} Mo disponibles sur ${memTotal} Mo.`, mem.trim(), 'Vérifier les processus gourmands ou augmenter la mémoire.', 'RESOURCES') }
  const cores = parseInt(nproc, 10) || 0, load1 = parseFloat(load) || 0
  facts.cores = cores || null; facts.load1 = load1 || null
  if (cores && load1 > cores * 2) add('INFO', 'Charge CPU élevée', `Charge sur 1 minute : ${load1} pour ${cores} cœur(s).`, load.trim(), 'Identifier les processus en cause.', 'RESOURCES')

  // --- Docker ---
  const [dockerPs = '', sock = ''] = split(out.docker ?? '')
  if (dockerPs.trim() && dockerPs.trim() !== 'NA' && dockerPs.trim() !== 'NOPERM') {
    const pub = dockerPs.split('\n').filter((l) => /0\.0\.0\.0:(1433|3306|5432|6379|9200|27017)->/.test(l))
    facts.containers = dockerPs.split('\n').filter(Boolean).length
    if (pub.length) add('HIGH', 'Conteneur de base de données publié sur toutes les interfaces', 'Docker contourne ufw/iptables pour les ports publiés : la base est exposée malgré le pare-feu.', pub.join('\n').slice(0, 300), 'Publier sur 127.0.0.1:port uniquement ou utiliser un réseau Docker interne.', 'NETWORK', 'CWE-284')
    check('Conteneurs', 'Ports de bases de données non publiés publiquement', pub.length ? 'FAIL' : 'PASS', `${facts.containers} conteneur(s)`)
  }
  if (sock.trim() && /^66[0-9]$/.test(sock.trim())) add('HIGH', 'Socket Docker accessible à tous', 'Tout utilisateur local peut piloter Docker, donc obtenir root.', `/var/run/docker.sock : ${sock.trim()}`, 'Restreindre le socket au groupe docker (660 root:docker).', 'HARDENING', 'CWE-732')

  // --- Tentatives de connexion ---
  const failed = parseInt(out.logins ?? '', 10)
  if (!isNaN(failed)) { facts.failedLogins = failed; if (failed >= 100) add('INFO', `${failed} tentatives de connexion échouées récentes`, 'Le serveur est activement sollicité par des tentatives d\'intrusion (normal pour un serveur exposé, à surveiller).', `lastb : ${failed} entrées`, 'Limiter par fail2ban, restreindre SSH par pare-feu ou changer de port.', 'HARDENING', 'CWE-307') }

  // --- Journaux : vecteurs d'attaque observés ---
  const lg = analyzeLogs(out)
  findings.push(...lg.findings); checks.push(...lg.checks); facts.logs = lg.logs

  const score = Math.max(0, 100 - findings.reduce((a, f) => a + SEV_WEIGHT[f.severity], 0))
  const order: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
  return { checks, findings, facts, score }
}

/** Exécute un audit de serveur (dans le contexte du locataire) et enregistre le résultat. */
export async function runServerAudit(auditId: string) {
  const a = await asPlatform(() => prisma.serverAudit.findUnique({ where: { id: auditId }, include: { server: true } }))
  if (!a) return
  await asTenant(a.orgId, async () => {
    const s = a.server
    try {
      const ip = await resolveHost(s.host)
      const exposure = await Promise.all(PORTS.map(async (p) => ({ ...p, open: await probePort(ip, p.port) })))
      const client = await sshConnect({ host: ip, ...credentialsFor(s) })
      const out: Record<string, string> = {}
      try {
        for (const [k, cmd] of Object.entries(CMDS)) out[k] = await sshExec(client, cmd)
      } finally { client.end() }
      const res = analyze(out, exposure)
      await prisma.serverAudit.update({ where: { id: auditId }, data: { status: 'DONE', score: res.score, checks: JSON.stringify(res.checks), findings: JSON.stringify(res.findings), facts: JSON.stringify({ ...res.facts, exposure }), finishedAt: new Date() } })
      await prisma.server.update({ where: { id: s.id }, data: { lastStatus: 'OK', lastScore: res.score, lastCheckedAt: new Date() } })
      const crit = res.findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length
      await alert(a.orgId, { type: crit ? 'SERVER_RISK' : 'SERVER_AUDIT_DONE', title: crit ? `Serveur ${s.name} : ${crit} constat(s) critique(s) ou élevé(s)` : `Audit du serveur ${s.name} terminé`, body: `Score ${res.score}/100 — ${res.findings.length} constat(s)`, link: `/app/servers?audit=${auditId}`, important: crit > 0 })
    } catch (e: any) {
      const msg = String(e?.message ?? e).slice(0, 300)
      await prisma.serverAudit.update({ where: { id: auditId }, data: { status: 'FAILED', error: msg, finishedAt: new Date() } })
      await prisma.server.update({ where: { id: s.id }, data: { lastStatus: 'ERROR', lastCheckedAt: new Date() } })
      await alert(a.orgId, { type: 'SERVER_AUDIT_FAILED', title: `Audit du serveur ${s.name} en échec`, body: msg, link: '/app/servers' })
    }
  })
}

/** Test de connexion (sans audit) : résout l'hôte, ouvre la session SSH, exécute une commande inoffensive. */
export async function testServer(s: any): Promise<{ ok: boolean; detail: string }> {
  const ip = await resolveHost(s.host)
  const client = await sshConnect({ host: ip, ...credentialsFor(s) })
  try {
    const who = (await sshExec(client, 'id -un 2>/dev/null; uname -sr 2>/dev/null', 8000)).trim().replace(/\n/g, ' · ')
    return { ok: true, detail: `Connecté à ${s.host}:${s.port} (${who || 'session ouverte'})` }
  } finally { client.end() }
}
export const parseAudit = (a: any) => ({ ...a, checks: safeJson(a.checks, []), findings: safeJson(a.findings, []), facts: safeJson(a.facts, {}) })
