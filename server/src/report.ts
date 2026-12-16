// Génération des rapports (section 10) : PDF détaillé par campagne, synthèse d'organisation, CSV, JSON et SARIF.
import PDFDocument from 'pdfkit'

const SEV_FR: Record<string, string> = { CRITICAL: 'Critique', HIGH: 'Élevée', MEDIUM: 'Moyenne', LOW: 'Faible', INFO: 'Information' }
const SEV_COLOR: Record<string, string> = { CRITICAL: '#b91c1c', HIGH: '#c2410c', MEDIUM: '#a16207', LOW: '#1d4ed8', INFO: '#475569' }
const STATUS_FR: Record<string, string> = { DETECTED: 'Détectée', CONFIRMED: 'Confirmée', ASSIGNED: 'Assignée', IN_PROGRESS: 'En cours', FIXED: 'Corrigée', RETESTED: 'Retestée', CLOSED: 'Clôturée', FALSE_POSITIVE: 'Faux positif' }
const MODULE_FR: Record<string, string> = { QA: 'QA', SECURITY: 'Sécurité', API: 'API', PERFORMANCE: 'Performance' }
const GROUP_FR: Record<string, string> = { STATIC: 'Contrôles statiques', BROWSER: 'Navigateur', ACCESSIBILITY: 'Accessibilité', FORMS: 'Formulaires', VISUAL: 'Comparaison visuelle', API: 'API', PERF: 'Performance', LOAD: 'Test de charge' }
const fmtDate = (d: any) => (d ? new Date(d).toLocaleString('fr-FR') : '-')
// La police intégrée ne couvre que le jeu Latin-1 : on remplace le reste
const safe = (s: any) => String(s ?? '').replace(/[→]/g, '->').replace(/[…]/g, '...').replace(/[≥]/g, '>=').replace(/[—]/g, '-').replace(/[«»]/g, '"').replace(/[^\x09\x0A\x0D\x20-\x7E -ÿ]/g, '?')

const INK = '#0f2339', ACCENT = '#5b4bdb', TEXT = '#1f2937', MUTED = '#64748b', LINE = '#e2e5f2'

export function buildCsv(scan: any): string {
  const esc = (v: any) => {
    let s = String(v ?? '')
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s // neutralise les formules dans les tableurs
    return `"${s.replace(/"/g, '""')}"`
  }
  const rows = [['type', 'module', 'gravite_ou_statut', 'titre', 'ressource', 'preuve_ou_detail', 'recommandation', 'cwe', 'owasp', 'statut_suivi']]
  for (const f of scan.findings) rows.push(['constat', f.module, f.severity, f.title, f.resource, f.evidence, f.recommendation, f.cwe, f.owasp, f.status])
  for (const t of scan.testResults) rows.push(['test', t.group, t.status, t.name, scan.application.url, t.detail, '', '', '', t.browser])
  for (const m of scan.metrics) rows.push(['metrique', m.group, '', m.name, scan.application.url, `${m.value} ${m.unit}`, '', '', '', ''])
  return '﻿' + rows.map((r) => r.map(esc).join(';')).join('\r\n')
}

/** SARIF 2.1.0 : format d'échange des constats (import dans GitHub Code Scanning, IDE, outils de suivi). */
export function buildSarif(scan: any): any {
  const level: Record<string, string> = { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note', INFO: 'note' }
  const rules = new Map<string, any>()
  const results = scan.findings.map((f: any) => {
    const id = `SX-${f.category || f.module}-${f.title.replace(/[^a-z0-9]+/gi, '-').slice(0, 40)}`.toUpperCase()
    if (!rules.has(id)) rules.set(id, { id, name: f.title, shortDescription: { text: f.title }, fullDescription: { text: f.description }, help: { text: f.recommendation }, properties: { tags: [f.category, f.cwe, f.owasp].filter(Boolean), 'security-severity': ({ CRITICAL: '9.5', HIGH: '7.5', MEDIUM: '5.0', LOW: '2.5', INFO: '0.0' } as any)[f.severity] } })
    return { ruleId: id, level: level[f.severity], message: { text: `${f.description}\n\nPreuve : ${f.evidence}\n\nRecommandation : ${f.recommendation}` }, locations: [{ physicalLocation: { artifactLocation: { uri: f.resource } } }], properties: { severity: f.severity, status: f.status, cwe: f.cwe, owasp: f.owasp, fingerprint: f.fingerprint } }
  })
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'SentinelX', version: '1.0', informationUri: 'https://sentinelx.local', rules: [...rules.values()] } }, results, invocations: [{ executionSuccessful: scan.status === 'DONE', startTimeUtc: scan.startedAt, endTimeUtc: scan.finishedAt }] }] }
}

// ---------- Primitives de dessin PDF ----------
function pdfDoc(title: string) {
  const doc = new PDFDocument({ size: 'A4', margin: 50, info: { Title: safe(title), Author: 'SentinelX' }, bufferPages: true })
  const chunks: Buffer[] = []
  doc.on('data', (c: Buffer) => chunks.push(c))
  const W = doc.page.width - 100
  // Saut de page uniquement si la page courante contient déjà quelque chose : évite les pages vides
  const TOP = doc.page.margins.top
  const origAddPage = doc.addPage.bind(doc)
  doc.addPage = ((...args: any[]) => (doc.y <= TOP + 2 && (doc as any)._pageBuffer?.length ? doc : origAddPage(...args))) as any
  const h2 = (t: string) => {
    if (doc.y > 690) doc.addPage()
    doc.moveDown(1).fillColor(INK).font('Helvetica-Bold').fontSize(14).text(safe(t))
    doc.moveTo(50, doc.y + 2).lineTo(50 + W, doc.y + 2).strokeColor(ACCENT).lineWidth(1.5).stroke()
    doc.moveDown(0.6).fillColor(TEXT).font('Helvetica').fontSize(10)
  }
  const kv = (k: string, v: any) => doc.font('Helvetica-Bold').fillColor(TEXT).text(safe(k) + ' : ', { continued: true }).font('Helvetica').text(safe(v))
  const para = (t: string, color = TEXT, size = 10) => doc.fillColor(color).font('Helvetica').fontSize(size).text(safe(t)).fontSize(10).fillColor(TEXT)
  /** Barres horizontales : [{label, value, color}] */
  const bars = (items: Array<{ label: string; value: number; color: string }>, max?: number) => {
    const m = Math.max(1, max ?? Math.max(...items.map((i) => i.value)))
    for (const it of items) {
      if (doc.y > 740) doc.addPage()
      const y = doc.y
      doc.font('Helvetica').fontSize(9).fillColor(MUTED).text(safe(it.label), 50, y + 1, { width: 90 })
      doc.roundedRect(145, y, W - 140, 11, 3).fillColor('#eff1fa').fill()
      if (it.value > 0) doc.roundedRect(145, y, Math.max(6, ((W - 140) * it.value) / m), 11, 3).fillColor(it.color).fill()
      doc.fillColor(TEXT).font('Helvetica-Bold').fontSize(9).text(String(it.value), 50 + W - 30, y + 1, { width: 30, align: 'right' })
      doc.y = y + 16
    }
    doc.x = 50
    doc.moveDown(0.5)
  }
  /** Courbe simple : valeurs numériques successives */
  const line = (values: Array<number | null>, opts: { height?: number; label?: string; unit?: string; color?: string } = {}) => {
    const H = opts.height ?? 90
    if (doc.y > 760 - H) doc.addPage()
    const x0 = 50, y0 = doc.y + 6, w = W, h = H
    const vals = values.filter((v): v is number => v != null)
    const max = Math.max(1, ...vals), min = 0
    doc.rect(x0, y0, w, h).strokeColor(LINE).lineWidth(0.5).stroke()
    for (let i = 1; i < 4; i++) doc.moveTo(x0, y0 + (h * i) / 4).lineTo(x0 + w, y0 + (h * i) / 4).strokeColor('#f1f3fa').stroke()
    doc.fontSize(7).fillColor(MUTED).text(safe(`${Math.round(max)}${opts.unit ?? ''}`), x0 + 3, y0 + 2).text(safe(`${min}${opts.unit ?? ''}`), x0 + 3, y0 + h - 10)
    if (values.length > 1) {
      let started = false
      values.forEach((v, i) => {
        if (v == null) return
        const px = x0 + (i / (values.length - 1)) * w, py = y0 + h - ((v - min) / (max - min || 1)) * (h - 14) - 6
        if (!started) { doc.moveTo(px, py); started = true } else doc.lineTo(px, py)
      })
      doc.strokeColor(opts.color ?? ACCENT).lineWidth(1.5).stroke()
    }
    doc.y = y0 + h + 4
    doc.x = 50
    if (opts.label) para(opts.label, MUTED, 8)
  }
  const scoreBadge = (score: number | null, label: string, x: number, y: number) => {
    const c = score == null ? MUTED : score >= 75 ? '#15803d' : score >= 50 ? '#a16207' : '#b91c1c'
    doc.roundedRect(x, y, 110, 54, 8).fillColor('#f6f7fc').fill()
    doc.fillColor(c).font('Helvetica-Bold').fontSize(22).text(score == null ? '-' : String(score), x, y + 8, { width: 110, align: 'center' })
    doc.fillColor(MUTED).font('Helvetica').fontSize(8.5).text(safe(label), x, y + 36, { width: 110, align: 'center' })
  }
  const finish = (): Promise<Buffer> => new Promise((resolve, reject) => {
    const range = doc.bufferedPageRange()
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i)
      doc.fontSize(8).fillColor(MUTED).text(safe(`SentinelX - ${title} - page ${i + 1} / ${range.count}`), 50, doc.page.height - 36, { width: W, align: 'center', lineBreak: false })
    }
    doc.on('end', () => resolve(Buffer.concat(chunks)))
    doc.on('error', reject)
    doc.end()
  })
  return { doc, W, h2, kv, para, bars, line, scoreBadge, finish }
}

function findingBlock(p: ReturnType<typeof pdfDoc>, f: any, i: number) {
  const { doc, kv } = p
  if (doc.y > 640) doc.addPage()
  doc.moveDown(0.5).font('Helvetica-Bold').fontSize(11).fillColor(SEV_COLOR[f.severity] ?? TEXT).text(safe(`${i + 1}. [${SEV_FR[f.severity] ?? f.severity}] ${f.title}`))
  doc.fillColor(TEXT).fontSize(9.5).font('Helvetica')
  doc.text(safe(f.description))
  kv('Ressource', f.resource)
  kv('Preuve', f.evidence)
  kv('Recommandation', String(f.recommendation ?? '').split(/\n\nExemple de configuration :/)[0].trim())
  const refs = [f.cwe, f.owasp].filter(Boolean).join(' - ')
  if (refs) kv('Références', refs)
  kv('Statut', `${STATUS_FR[f.status] ?? f.status}${f.occurrences > 1 ? ` (vu ${f.occurrences} fois depuis le ${fmtDate(f.firstSeenAt)})` : ''}`)
  if (f.note) kv('Note', f.note)
}

export async function buildPdf(scan: any, orgName: string): Promise<Buffer> {
  const p = pdfDoc(`Rapport d'audit ${scan.application.name}`)
  const { doc, W, h2, kv, para, bars, line, scoreBadge } = p
  const s = scan.summary ?? {}

  // --- Page de garde ---
  doc.rect(0, 0, doc.page.width, 150).fillColor(INK).fill()
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(28).text('SENTINELX', 50, 48)
  doc.fillColor('#9b8cff').font('Helvetica').fontSize(13).text(safe(scan.profile === 'LOAD' ? 'Rapport de test de charge' : "Rapport d'audit"), 50, 86)
  doc.fillColor('#c7cbe6').fontSize(10).text(safe(`${scan.application.name} - ${fmtDate(scan.startedAt)}`), 50, 108)
  doc.y = 175
  doc.fillColor(TEXT).font('Helvetica').fontSize(10)
  const duration = scan.startedAt && scan.finishedAt ? `${Math.round((new Date(scan.finishedAt).getTime() - new Date(scan.startedAt).getTime()) / 1000)} s` : '-'
  kv('Organisation', orgName)
  kv('Application', `${scan.application.name} (${scan.application.environment}, ${scan.application.type})`)
  kv('Cible', scan.application.url)
  kv('Date', fmtDate(scan.startedAt))
  kv('Durée', duration)
  kv('Modules exécutés', scan.modules.split(',').map((m: string) => MODULE_FR[m] ?? m).join(', '))
  kv('Profil', `${scan.profile}${s.active ? ' (contrôles actifs autorisés)' : ' (contrôles passifs)'}`)
  kv('Requêtes émises', scan.requestsMade ?? '-')
  kv('Référence', scan.id)

  // Scores
  doc.moveDown(1)
  const y = doc.y
  const badges: Array<[number | null, string]> = [[scan.score, 'Score global']]
  if (s.qa && !s.qa.error) badges.push([s.qa.rate, 'QA (taux de réussite)'])
  if (s.security && !s.security.error) badges.push([s.security.score, 'Sécurité'])
  if (s.api && !s.api.error) badges.push([s.api.score, 'API'])
  if (s.performance && !s.performance.error) badges.push([s.performance.score, 'Performance'])
  badges.slice(0, 4).forEach(([v, l], i) => scoreBadge(v, l, 50 + i * 122, y))
  doc.y = y + 64
  doc.x = 50

  // --- Synthèse ---
  h2('Synthèse')
  if (s.qa) para(s.qa.error ? `QA : échec du module (${s.qa.error})` : `QA : ${s.qa.passed} test(s) réussi(s) sur ${s.qa.total} (${s.qa.rate} %)${s.qa.skipped ? `, ${s.qa.skipped} ignoré(s)` : ''}${s.qa.browserRan ? ' - tests en navigateur réel inclus' : ''}.`)
  if (s.security) {
    const c = s.security.counts ?? {}
    para(s.security.error ? `Sécurité : échec du module (${s.security.error})` : `Sécurité : ${s.security.total} constat(s) - Critique ${c.CRITICAL ?? 0}, Élevée ${c.HIGH ?? 0}, Moyenne ${c.MEDIUM ?? 0}, Faible ${c.LOW ?? 0}, Information ${c.INFO ?? 0}.`)
  }
  if (s.api) para(s.api.error ? `API : échec du module (${s.api.error})` : `API : ${s.api.total} constat(s), ${s.api.passed}/${s.api.tests} test(s) dynamique(s) réussi(s)${s.api.info?.operations != null ? `, ${s.api.info.operations} opération(s) documentée(s)` : ''}.`)
  if (s.performance) para(s.performance.error ? `Performance : échec du module (${s.performance.error})` : `Performance : score ${s.performance.score}/100 - temps moyen ${s.performance.avg} ms, P95 ${s.performance.p95} ms${s.performance.vitals?.lcp ? `, LCP ${Math.round(s.performance.vitals.lcp)} ms` : ''}.`)
  if (s.load) para(`Test de charge : ${s.load.vus} utilisateurs virtuels pendant ${s.load.seconds} s${s.load.aborted ? ` - ${s.load.aborted}` : ''}.`)
  if (scan.comparison) {
    const c = scan.comparison
    doc.moveDown(0.4)
    para(`Comparaison avec l'audit du ${fmtDate(c.previousDate)} : ${c.fixed.length} corrigée(s), ${c.added.length} nouvelle(s), ${c.persistent} persistante(s).`)
  }
  const counts = s.security?.counts ?? s.api?.counts
  if (scan.findings.length) {
    doc.moveDown(0.6)
    const by: any = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
    scan.findings.forEach((f: any) => by[f.severity]++)
    bars(Object.keys(by).map((k) => ({ label: SEV_FR[k], value: by[k], color: SEV_COLOR[k] })))
  }
  void counts

  // --- Constats ---
  const secF = scan.findings.filter((f: any) => f.module === 'SECURITY')
  const apiF = scan.findings.filter((f: any) => f.module === 'API')
  const otherF = scan.findings.filter((f: any) => f.module !== 'SECURITY' && f.module !== 'API')
  if (scan.modules.includes('SECURITY')) {
    h2(`Vulnérabilités et constats de sécurité (${secF.length})`)
    if (!secF.length) para('Aucun constat relevé par les contrôles exécutés.')
    secF.forEach((f: any, i: number) => findingBlock(p, f, i))
    doc.fontSize(10)
  }
  if (scan.modules.includes('API')) {
    h2(`Sécurité de l'API (${apiF.length} constat(s))`)
    if (s.api?.info) {
      kv('Spécification', s.api.info.specUrl ?? '-')
      kv('Opérations', `${s.api.info.operations ?? 0} (dont ${s.api.info.secured ?? 0} protégées)`)
      kv("Schémas d'authentification", (s.api.info.schemes ?? []).join(', ') || 'aucun')
    }
    if (!apiF.length) para('Aucun constat relevé.')
    apiF.forEach((f: any, i: number) => findingBlock(p, f, i))
    doc.fontSize(10)
  }
  if (otherF.length) {
    h2(`Autres constats (${otherF.length})`)
    otherF.forEach((f: any, i: number) => findingBlock(p, f, i))
    doc.fontSize(10)
  }

  // --- Analyse détaillée de la sécurité ---
  const si = s.security?.info
  if (si && (si.headers?.length || si.pages?.length)) {
    h2('Analyse détaillée de la sécurité')
    if (si.tls) kv('TLS', `${si.tls.protocol ?? '-'} / ${si.tls.cipher ?? '-'} - certificat ${si.tls.authorized ? 'valide' : 'NON VALIDE'}${si.tls.daysLeft != null ? `, expire dans ${si.tls.daysLeft} jour(s)` : ''}${si.tls.tls13 != null ? ` - TLS 1.3 : ${si.tls.tls13 ? 'oui' : 'non'}` : ''}${si.tls.alpn ? ` - ALPN ${si.tls.alpn}` : ''}`)
    if (si.headers?.length) {
      doc.moveDown(0.4).font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text('En-têtes de sécurité de la page principale').fontSize(10).fillColor(TEXT)
      for (const x of si.headers) {
        if (doc.y > 740) doc.addPage()
        const color = x.state === 'OK' ? '#15803d' : x.state === 'ABSENT' || x.state === 'FAIBLE' ? '#b91c1c' : x.state === 'PARTIEL' ? '#a16207' : MUTED
        doc.font('Helvetica-Bold').fillColor(color).fontSize(9.5).text(safe(x.state.padEnd(8)), { continued: true }).fillColor(TEXT).text(safe(`${x.name} - ${x.note}${x.value ? ` (${x.value})` : ''}`))
      }
      doc.font('Helvetica').fontSize(10)
    }
    if (si.surface?.cookies?.length) kv('Cookies', si.surface.cookies.map((c: any) => `${c.name} [${[c.secure && 'Secure', c.httpOnly && 'HttpOnly', c.sameSite && `SameSite=${c.sameSite}`].filter(Boolean).join(', ') || 'aucun attribut'}]`).join(' ; '))
    if (si.surface?.technologies?.length) kv('Technologies détectées', si.surface.technologies.join(', '))
    if (si.surface?.scriptHosts?.length) kv('Scripts tiers', si.surface.scriptHosts.join(', '))
    if (si.pages?.length) {
      doc.moveDown(0.4).font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text(safe(`Pages analysées (${si.pages.filter((p: any) => !p.skipped).length} sur ${si.coverage?.pagesFound != null ? si.coverage.pagesFound + 1 : si.pages.length} trouvées)`)).fontSize(9.5).fillColor(TEXT).font('Helvetica')
      for (const p of si.pages) {
        if (doc.y > 740) doc.addPage()
        para(p.skipped ? `${p.url} - HTTP ${p.status} (ignorée)` : `${p.url} - HTTP ${p.status} - CSP ${p.csp ? 'oui' : 'non'}, anti-clickjacking ${p.xfo ? 'oui' : 'non'}, HSTS ${p.hsts ? 'oui' : 'non'}, ${p.forms} formulaire(s)${p.login ? ' dont connexion' : ''}, ${p.cookies} cookie(s), ${p.extScripts} script(s) tiers sans SRI`, TEXT, 9)
      }
      doc.fontSize(10)
    }
    if (si.coverage) para(`Couverture : profil ${si.coverage.profile}, contrôles ${si.coverage.active ? 'passifs et actifs non destructifs' : 'passifs uniquement'}${s.security.inconclusive ? `, ${s.security.inconclusive} contrôle(s) non concluant(s)` : ''}.`, MUTED, 9)
  }

  // --- Tests ---
  const groups = [...new Set(scan.testResults.map((t: any) => t.group))] as string[]
  if (scan.testResults.length) {
    h2(`Résultats des tests (${scan.testResults.length})`)
    for (const g of groups) {
      const list = scan.testResults.filter((t: any) => t.group === g)
      doc.moveDown(0.3).font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text(safe(`${GROUP_FR[g] ?? g} - ${list.filter((t: any) => t.status === 'PASS').length}/${list.filter((t: any) => t.status !== 'SKIP').length} réussis`))
      doc.fontSize(10)
      for (const t of list) {
        if (doc.y > 720) doc.addPage()
        const color = t.status === 'PASS' ? '#15803d' : t.status === 'FAIL' ? '#b91c1c' : MUTED
        doc.font('Helvetica-Bold').fillColor(color).text(t.status === 'PASS' ? 'RÉUSSI  ' : t.status === 'FAIL' ? 'ÉCHEC  ' : 'IGNORÉ  ', { continued: true })
        doc.fillColor(TEXT).text(safe(`${t.name}${t.browser ? ` [${t.browser}]` : ''}`))
        if (t.detail) doc.font('Helvetica').fontSize(9).fillColor(MUTED).text(safe(t.detail), { indent: 12 }).fontSize(10).fillColor(TEXT)
      }
    }
  }

  // --- Performance ---
  if (scan.metrics.length) {
    h2('Métriques de performance')
    const mgroups = [...new Set(scan.metrics.map((m: any) => m.group))] as string[]
    for (const g of mgroups) {
      doc.moveDown(0.3).font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text(safe({ SERVER: 'Serveur', VITALS: 'Core Web Vitals', LOAD: 'Test de charge', RESOURCES: 'Ressources' }[g] ?? g)).fontSize(10)
      for (const m of scan.metrics.filter((x: any) => x.group === g)) kv(m.name, `${m.value} ${m.unit}`)
    }
    if (s.performance?.samples?.length > 1) line(s.performance.samples, { label: `Temps de réponse des ${s.performance.samples.length} requêtes successives (ms)`, unit: ' ms' })
    if (s.loadSeries?.length > 1) {
      line(s.loadSeries.map((x: any) => x.p95), { label: 'P95 par seconde pendant le test de charge (ms)', unit: ' ms' })
      line(s.loadSeries.map((x: any) => x.rps), { label: 'Requêtes par seconde', color: '#15803d' })
    }
  }

  // --- Conclusion ---
  h2('Conclusion')
  const urgent = scan.findings.filter((f: any) => (f.severity === 'CRITICAL' || f.severity === 'HIGH') && f.status !== 'FALSE_POSITIVE').length
  para(urgent > 0 ? `${urgent} constat(s) de gravité élevée ou critique nécessitent une correction prioritaire. Un nouvel audit est recommandé après correction.` : scan.findings.length ? "Aucun constat de gravité élevée ou critique n'a été relevé par les contrôles exécutés. Les constats de gravité inférieure restent à traiter." : 'Aucun constat relevé. Consultez le détail des tests exécutés ci-dessus.')
  doc.moveDown(0.6)
  para(`Périmètre : contrôles automatisés ${s.active ? 'passifs et actifs non destructifs' : 'passifs et non destructifs'}, exécutés sur une cible déclarée autorisée${scan.application.verifiedAt ? ' et dont la propriété a été vérifiée' : ''}. Ce rapport ne remplace pas un test d'intrusion complet ; l'absence de constat ne garantit pas l'absence de vulnérabilité.`, MUTED, 8.5)
  return p.finish()
}

/** Rapport de synthèse d'organisation sur une période : état de chaque application, tendances, constats ouverts. */
export async function buildSummaryPdf(data: { orgName: string; from: Date; to: Date; apps: any[]; scans: any[]; findings: any[]; incidents: any[]; uptime: Record<string, number | null> }): Promise<Buffer> {
  const p = pdfDoc('Rapport de synthèse')
  const { doc, h2, kv, para, bars, line, scoreBadge } = p
  doc.rect(0, 0, doc.page.width, 150).fillColor(INK).fill()
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(28).text('SENTINELX', 50, 48)
  doc.fillColor('#9b8cff').font('Helvetica').fontSize(13).text('Rapport de synthèse', 50, 86)
  doc.fillColor('#c7cbe6').fontSize(10).text(safe(`${data.orgName} - du ${data.from.toLocaleDateString('fr-FR')} au ${data.to.toLocaleDateString('fr-FR')}`), 50, 108)
  doc.y = 175
  doc.x = 50
  doc.fillColor(TEXT).font('Helvetica').fontSize(10)
  const done = data.scans.filter((s) => s.status === 'DONE')
  const avg = (a: number[]) => (a.length ? Math.round(a.reduce((x, y) => x + y, 0) / a.length) : null)
  const open = data.findings.filter((f) => !['FIXED', 'RETESTED', 'CLOSED', 'FALSE_POSITIVE'].includes(f.status))
  const y = doc.y
  scoreBadge(avg(done.map((s) => s.score).filter((x) => x != null)), 'Score moyen', 50, y)
  scoreBadge(done.length, 'Audits terminés', 172, y)
  scoreBadge(open.length, 'Constats ouverts', 294, y)
  scoreBadge(open.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length, 'Critiques / élevés', 416, y)
  doc.y = y + 64
  doc.x = 50
  h2('Constats ouverts par gravité')
  const by: any = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  open.forEach((f) => by[f.severity]++)
  bars(Object.keys(by).map((k) => ({ label: SEV_FR[k], value: by[k], color: SEV_COLOR[k] })))
  h2('Applications')
  for (const a of data.apps) {
    if (doc.y > 700) doc.addPage()
    const last = done.filter((s) => s.applicationId === a.id).sort((x, y2) => new Date(y2.createdAt).getTime() - new Date(x.createdAt).getTime())[0]
    const openA = open.filter((f) => f.applicationId === a.id)
    doc.font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text(safe(`${a.name} (${a.environment})`)).fontSize(10).fillColor(TEXT)
    kv('URL', a.url)
    kv('Dernier audit', last ? `${fmtDate(last.createdAt)} - score ${last.score ?? '-'}/100` : 'aucun sur la période')
    kv('Constats ouverts', `${openA.length} (${openA.filter((f) => f.severity === 'CRITICAL').length} critique(s), ${openA.filter((f) => f.severity === 'HIGH').length} élevé(s))`)
    kv('Disponibilité', data.uptime[a.id] != null ? `${data.uptime[a.id]} %` : 'non surveillée')
    kv('Incidents', String(data.incidents.filter((i) => i.applicationId === a.id).length))
    doc.moveDown(0.5)
  }
  if (done.length > 1) {
    h2('Évolution des scores')
    line(done.sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()).map((s) => s.score), { label: `Score global des ${done.length} audits terminés, du plus ancien au plus récent` })
  }
  h2('Constats critiques et élevés ouverts')
  const top = open.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').slice(0, 25)
  if (!top.length) para('Aucun constat critique ou élevé ouvert.')
  top.forEach((f, i) => findingBlock(p, f, i))
  doc.fontSize(10)
  h2('Incidents de disponibilité')
  if (!data.incidents.length) para('Aucun incident sur la période.')
  for (const i of data.incidents.slice(0, 30)) {
    if (doc.y > 740) doc.addPage()
    para(`${fmtDate(i.startedAt)} - ${i.title} - ${i.status === 'RESOLVED' ? `résolu le ${fmtDate(i.resolvedAt)}` : i.status === 'ACKNOWLEDGED' ? 'pris en charge' : 'ouvert'} (${i.occurrences} occurrence(s))`)
  }
  return p.finish()
}

// ---------- Rapport de sécurité par projet ----------
const VSTATUS_FR: Record<string, string> = { EXPOSED: 'Exposé', NOTICE: 'À surveiller', OK: 'Aucun constat', UNTESTED: 'Non testé' }
const VSTATUS_COLOR: Record<string, string> = { EXPOSED: '#b91c1c', NOTICE: '#a16207', OK: '#15803d', UNTESTED: '#64748b' }
const LEVEL_FR: Record<string, string> = { P1: 'P1 - Immédiat', P2: 'P2 - Court terme', P3: 'P3 - Planifié', P4: 'P4 - Amélioration' }
const LEVEL_COLOR: Record<string, string> = { P1: '#b91c1c', P2: '#c2410c', P3: '#a16207', P4: '#475569' }
const yesNo = (v: any) => (v == null ? 'non évalué' : v ? 'oui' : 'non')

/** Rapport de sécurité d'un projet : recensement des vecteurs, authentification/autorisation, chiffrement, priorités. */
export async function buildProjectPdf(d: any): Promise<Buffer> {
  const p = pdfDoc(`Rapport de sécurité - ${d.project.name}`)
  const { doc, W, h2, kv, para, bars, scoreBadge } = p
  const h3 = (t: string) => {
    if (doc.y > 720) doc.addPage()
    doc.moveDown(0.5).font('Helvetica-Bold').fontSize(11).fillColor(INK).text(safe(t)).fontSize(10).fillColor(TEXT).font('Helvetica')
  }
  doc.rect(0, 0, doc.page.width, 150).fillColor(INK).fill()
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(28).text('SENTINELX', 50, 48)
  doc.fillColor('#9b8cff').font('Helvetica').fontSize(13).text('Rapport de sécurité du projet', 50, 86)
  doc.fillColor('#c7cbe6').fontSize(10).text(safe(`${d.project.name} - ${fmtDate(d.generatedAt)}`), 50, 108)
  doc.y = 175
  doc.x = 50
  doc.fillColor(TEXT).font('Helvetica').fontSize(10)
  kv('Organisation', d.orgName)
  kv('Projet', `${d.project.name}${d.project.description ? ` - ${d.project.description}` : ''}`)
  if (d.project.techLead) kv('Responsable technique', d.project.techLead)
  kv('Applications', `${d.coverage.applications} déclarée(s), ${d.coverage.scanned} auditée(s), ${d.coverage.activeTested} avec contrôles actifs`)
  kv('Généré le', fmtDate(d.generatedAt))
  doc.moveDown(1)
  const y0 = doc.y
  scoreBadge(d.totals.open, 'Possibilités d\'attaque ouvertes', 50, y0)
  scoreBadge(d.totals.byLevel.P1, 'Priorité P1 (immédiat)', 172, y0)
  scoreBadge(d.totals.byLevel.P2, 'Priorité P2 (court terme)', 294, y0)
  scoreBadge(d.vectors.filter((v: any) => v.status === 'EXPOSED').length, 'Vecteurs exposés', 416, y0)
  doc.y = y0 + 64
  doc.x = 50

  h2('Synthèse')
  const exposed = d.vectors.filter((v: any) => v.status === 'EXPOSED')
  para(exposed.length ? `${exposed.length} vecteur(s) d'attaque présentent au moins un constat de gravité faible à critique : ${exposed.map((v: any) => v.label).join(', ')}.` : d.coverage.scanned ? "Aucun vecteur d'attaque exposé parmi les contrôles exécutés." : "Aucune application de ce projet n'a encore été auditée : lancez un audit pour alimenter ce rapport.")
  if (d.coverage.unscanned.length) para(`Applications sans audit terminé : ${d.coverage.unscanned.join(', ')}.`, MUTED, 9)
  doc.moveDown(0.5)
  bars(Object.keys(d.totals.bySeverity).map((k) => ({ label: SEV_FR[k], value: d.totals.bySeverity[k], color: SEV_COLOR[k] })))

  // 1. Recensement des vecteurs d'attaque
  h2("1. Recensement des vecteurs d'attaque")
  para("Chaque vecteur regroupe les constats relevés sur les applications du projet. L'état « Non testé » signifie qu'aucun audit (ou aucun contrôle actif autorisé) n'a couvert ce vecteur.", MUTED, 9)
  for (const v of d.vectors) {
    if (doc.y > 680) doc.addPage()
    doc.moveDown(0.5).font('Helvetica-Bold').fontSize(10.5).fillColor(VSTATUS_COLOR[v.status]).text(safe(`[${VSTATUS_FR[v.status]}] ${v.label}`))
    doc.fillColor(TEXT).font('Helvetica').fontSize(9.5).text(safe(v.description))
    kv('Scénario', v.attack)
    kv('Prévention', v.mitigation)
    kv('Constats', v.findings ? `${v.findings} - ${Object.keys(v.bySeverity).filter((k) => v.bySeverity[k]).map((k) => `${v.bySeverity[k]} ${SEV_FR[k].toLowerCase()}`).join(', ')}${v.applications.length ? ` - ${v.applications.join(', ')}` : ''}` : 'aucun')
    if (v.top.length) kv('Principaux', v.top.map((t: any) => `#${t.rank} ${t.title} (${t.application})`).join(' ; '))
  }
  doc.fontSize(10)

  // 2. Authentification et autorisation
  h2('2. Authentification et autorisation des utilisateurs')
  for (const a of d.applications) {
    h3(`${a.name} (${a.environment}) - ${a.url}`)
    if (!a.lastScan) { para('Aucun audit terminé.', MUTED, 9); continue }
    const au = a.auth
    if (au.loginForm == null && !au.api) para("Inventaire non disponible : relancez un audit pour collecter les points d'entrée.", MUTED, 9)
    else {
      kv('Formulaire de connexion sur la page principale', yesNo(au.loginForm))
      kv('Authentification HTTP (WWW-Authenticate)', au.httpAuth ?? 'non')
      kv('Fournisseurs externes (SSO / OAuth)', au.sso.length ? au.sso.join(', ') : 'aucun détecté')
      kv("Points d'entrée identifiés", au.entryPoints.length ? au.entryPoints.join(', ') : 'aucun lien de connexion / administration détecté')
      kv('Cookies posés', au.cookies.length ? au.cookies.map((c: any) => `${c.name}${c.session ? ' (session)' : ''} [${[c.secure && 'Secure', c.httpOnly && 'HttpOnly', c.sameSite && `SameSite=${c.sameSite}`].filter(Boolean).join(', ') || 'aucun attribut'}]`).join(' ; ') : 'aucun')
    }
    if (au.api) kv('API', `${au.api.operations} opération(s) documentée(s), ${au.api.secured} protégée(s), ${au.api.unsecured} sans exigence d'authentification - schémas : ${au.api.schemes.join(', ') || 'aucun'}`)
    kv('Constats', [au.issues.auth && 'authentification', au.issues.authz && 'autorisation', au.issues.session && 'sessions / cookies', au.issues.csrf && 'CSRF'].filter(Boolean).join(', ') || 'aucun constat ouvert sur ces vecteurs')
  }
  const authF = d.prioritized.filter((f: any) => ['AUTH', 'AUTHZ', 'SESSION', 'CSRF'].includes(f.vector))
  if (authF.length) { h3(`Constats liés (${authF.length})`); authF.forEach((f: any, i: number) => findingBlock(p, f, i)); doc.fontSize(10) }

  // 3. Chiffrement du trafic
  h2('3. Chiffrement du trafic web')
  for (const a of d.applications) {
    h3(`${a.name} (${a.environment}) - ${a.url}`)
    if (!a.lastScan) { para('Aucun audit terminé.', MUTED, 9); continue }
    const e = a.encryption
    kv('HTTPS', e.https ? `oui (${e.finalUrl ?? a.url})` : 'NON - trafic en clair')
    if (e.tls) {
      kv('Certificat', `${e.tls.subject ?? '-'} émis par ${e.tls.issuer ?? '-'} - ${e.tls.authorized ? 'valide' : `NON VALIDE (${e.tls.error})`}${e.tls.daysLeft != null ? ` - expire dans ${e.tls.daysLeft} jour(s)` : ''}`)
      kv('Protocole négocié', `${e.tls.protocol ?? '-'} / ${e.tls.cipher ?? '-'}${e.tls.curve ? ` (${e.tls.curve})` : e.tls.bits ? ` (RSA ${e.tls.bits} bits)` : ''}`)
      kv('TLS 1.3', yesNo(e.tls13))
      kv('HTTP/2 (ALPN)', e.alpn ? e.alpn : 'non évalué')
    } else if (e.tlsError) kv('TLS', `sonde en échec : ${e.tlsError}`)
    kv('TLS 1.0 / 1.1 encore accepté', e.legacyTls ? 'OUI' : 'non')
    kv('HSTS', e.hsts ? (e.hsts.present ? `max-age=${e.hsts.maxAge}${e.hsts.includeSubDomains ? ', includeSubDomains' : ''}${e.hsts.preload ? ', preload' : ''}` : 'absent') : 'non évalué')
    kv('HTTP redirigé vers HTTPS', e.httpNotRedirected ? 'NON' : 'oui / non applicable')
    kv('Contenu mixte', e.mixedContent ? 'OUI' : 'non')
    if (e.dns) kv('CAA (autorités de certification autorisées)', yesNo(e.dns.caa))
  }
  const encF = d.prioritized.filter((f: any) => f.vector === 'TRANSPORT')
  if (encF.length) { h3(`Constats liés (${encF.length})`); encF.forEach((f: any, i: number) => findingBlock(p, f, i)); doc.fontSize(10) }

  // 4. Toutes les possibilités d'attaque par priorité
  h2(`4. Toutes les possibilités d'attaque par ordre de priorité (${d.prioritized.length})`)
  para("Priorité = gravité du constat, exposition de l'environnement (production), confirmation, persistance entre audits et criticité du vecteur. P1 : corriger immédiatement ; P2 : sous 30 jours ; P3 : planifier ; P4 : amélioration continue.", MUTED, 9)
  if (!d.prioritized.length) para('Aucun constat ouvert.')
  let lastLevel = ''
  d.prioritized.forEach((f: any, i: number) => {
    if (f.level !== lastLevel) {
      lastLevel = f.level
      if (doc.y > 680) doc.addPage()
      doc.moveDown(0.6).font('Helvetica-Bold').fontSize(12).fillColor(LEVEL_COLOR[f.level]).text(safe(`${LEVEL_FR[f.level]} (${d.totals.byLevel[f.level]})`)).fillColor(TEXT).fontSize(10)
    }
    findingBlock(p, { ...f, title: `${f.title} - ${f.application}` }, i)
    kv('Vecteur', `${f.vectorLabel} - priorité ${f.priority}`)
  })
  doc.fontSize(10)

  // 5. Couverture
  h2('5. Couverture et limites')
  for (const a of d.applications) kv(a.name, a.lastScan ? `audit du ${fmtDate(a.lastScan.date)} - score ${a.lastScan.score ?? '-'}/100 - modules ${a.lastScan.modules} - ${a.lastScan.active ? 'contrôles actifs inclus' : 'contrôles passifs uniquement'}${a.verifiedAt ? ' - propriété vérifiée' : ''}` : "aucun audit terminé")
  doc.moveDown(0.6)
  para("Ce rapport agrège les constats des derniers audits automatisés de chaque application. Les contrôles sont passifs ou actifs non destructifs et n'incluent aucune tentative d'exploitation : il ne remplace pas un test d'intrusion manuel, et l'absence de constat ne garantit pas l'absence de vulnérabilité.", MUTED, 8.5)
  void W
  return p.finish()
}

// ---------- Rapport d'audit de serveur (configuration et journaux) ----------
const CHECK_FR: Record<string, string> = { PASS: 'Conforme', FAIL: 'À corriger', INFO: 'Info', SKIP: 'Non évalué' }
const CHECK_COLOR: Record<string, string> = { PASS: '#15803d', FAIL: '#b91c1c', INFO: MUTED, SKIP: '#a16207' }
export async function buildServerPdf(a: any, orgName: string): Promise<Buffer> {
  const p = pdfDoc(`Audit du serveur ${a.server.name}`)
  const { doc, h2, kv, para, bars, scoreBadge } = p
  const f = a.facts ?? {}, logs = f.logs ?? {}
  doc.rect(0, 0, doc.page.width, 150).fillColor(INK).fill()
  doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(28).text('SENTINELX', 50, 48)
  doc.fillColor('#9b8cff').font('Helvetica').fontSize(13).text("Rapport d'audit de serveur", 50, 86)
  doc.fillColor('#c7cbe6').fontSize(10).text(safe(`${a.server.name} - ${a.server.host}:${a.server.port} - ${fmtDate(a.createdAt)}`), 50, 108)
  doc.y = 175; doc.x = 50
  doc.fillColor(TEXT).font('Helvetica').fontSize(10)
  kv('Organisation', orgName)
  kv('Serveur', `${a.server.name} (${a.server.host}:${a.server.port}, compte ${a.server.username})`)
  kv('Système', `${f.os ?? '-'} - noyau ${f.kernel ?? '-'} - hôte ${f.hostname ?? '-'}`)
  kv('Date', fmtDate(a.createdAt))
  kv('Nature des contrôles', 'lecture seule par SSH, test de joignabilité de 16 ports depuis la plateforme, analyse des journaux récents')
  doc.moveDown(1)
  const y = doc.y
  const by: any = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  a.findings.forEach((x: any) => by[x.severity]++)
  scoreBadge(a.score, 'Score de configuration', 50, y)
  scoreBadge(by.CRITICAL + by.HIGH, 'Critiques + élevés', 172, y)
  scoreBadge(a.checks.filter((c: any) => c.status === 'PASS').length, 'Contrôles conformes', 294, y)
  scoreBadge((f.openPorts ?? []).length, 'Ports ouverts (Internet)', 416, y)
  doc.y = y + 64; doc.x = 50

  h2('Synthèse')
  para(a.findings.length ? `${a.findings.length} constat(s) : critique ${by.CRITICAL}, élevée ${by.HIGH}, moyenne ${by.MEDIUM}, faible ${by.LOW}, information ${by.INFO}.` : 'Aucun constat : la configuration est conforme aux contrôles exécutés.')
  if (f.pendingUpdates != null) para(`Mises à jour en attente : ${f.pendingUpdates}${f.securityUpdates ? ` dont ${f.securityUpdates} de sécurité` : ''}. Ports joignables depuis Internet : ${(f.openPorts ?? []).join(', ') || 'aucun des 16 testés'}.`)
  if (a.findings.length) { doc.moveDown(0.4); bars(Object.keys(by).map((k) => ({ label: SEV_FR[k], value: by[k], color: SEV_COLOR[k] }))) }

  if (logs.measures?.length) {
    h2('Mesures de sécurité recommandées')
    para("Déduites des vecteurs d'attaque observés dans les journaux. P1 : immédiat, P2 : court terme, P3 : à planifier.", MUTED, 9)
    logs.measures.forEach((m: any, i: number) => { if (doc.y > 740) doc.addPage(); doc.font('Helvetica-Bold').fillColor(m.priority === 'P1' ? '#b91c1c' : m.priority === 'P2' ? '#c2410c' : MUTED).text(safe(`${i + 1}. [${m.priority}] `), { continued: true }).font('Helvetica').fillColor(TEXT).text(safe(m.text)) })
  }

  if (logs.ssh || logs.web || logs.kernel) {
    h2("Vecteurs d'attaque observés dans les journaux")
    if (logs.ssh) kv('SSH', `${logs.ssh.failed + logs.ssh.invalid} échec(s) d'authentification depuis ${logs.ssh.attackers} adresse(s), ${logs.ssh.accepted} connexion(s) acceptée(s)${logs.ssh.acceptedPassword ? ` dont ${logs.ssh.acceptedPassword} par mot de passe` : ''}${logs.ssh.window ? ` - fenêtre ${logs.ssh.window}` : ''}${logs.ssh.topAttackers?.length ? ` - principales sources : ${logs.ssh.topAttackers.slice(0, 5).map((x: any) => `${x.key} (${x.n})`).join(', ')}` : ''}${logs.ssh.topInvalidUsers?.length ? ` - comptes testés : ${logs.ssh.topInvalidUsers.slice(0, 5).map((x: any) => x.key).join(', ')}` : ''}`)
    if (logs.web) kv('Web', `${logs.web.requests} requête(s) de ${logs.web.uniqueIps} adresse(s), ${logs.web.status.s4} réponses 4xx, ${logs.web.status.s5} réponses 5xx, ${logs.web.scans} balayage(s) de chemins sensibles, ${logs.web.payloads} charge(s) d'attaque${logs.web.payloadKinds?.length ? ` (${logs.web.payloadKinds.map((x: any) => `${x.key} ${x.n}`).join(', ')})` : ''}, ${logs.web.loginPosts} tentative(s) de connexion web${logs.web.tools?.length ? ` - outils : ${logs.web.tools.map((x: any) => x.key).join(', ')}` : ''}`)
    if (logs.bans != null) kv('fail2ban', `${logs.bans} bannissement(s)`)
    if (logs.kernel?.length) kv('Noyau', logs.kernel.slice(0, 3).join(' | '))
  }

  h2(`Constats (${a.findings.length})`)
  if (!a.findings.length) para('Aucun constat.')
  a.findings.forEach((x: any, i: number) => {
    if (doc.y > 660) doc.addPage()
    doc.moveDown(0.5).font('Helvetica-Bold').fontSize(11).fillColor(SEV_COLOR[x.severity] ?? TEXT).text(safe(`${i + 1}. [${SEV_FR[x.severity]}] ${x.title}`))
    doc.fillColor(TEXT).fontSize(9.5).font('Helvetica').text(safe(x.description))
    kv('Preuve', x.evidence)
    kv('Recommandation', x.recommendation)
    if (x.cwe) kv('Référence', x.cwe)
  })
  doc.fontSize(10)

  h2(`Contrôles (${a.checks.length})`)
  const groups = [...new Set(a.checks.map((c: any) => c.group))] as string[]
  for (const g of groups) {
    if (doc.y > 720) doc.addPage()
    doc.moveDown(0.3).font('Helvetica-Bold').fontSize(10.5).fillColor(INK).text(safe(g)).fontSize(10)
    for (const c of a.checks.filter((x: any) => x.group === g)) {
      if (doc.y > 740) doc.addPage()
      doc.font('Helvetica-Bold').fillColor(CHECK_COLOR[c.status]).fontSize(9.5).text(safe(CHECK_FR[c.status].padEnd(11)), { continued: true }).fillColor(TEXT).font('Helvetica').text(safe(`${c.name}${c.detail ? ` - ${c.detail}` : ''}`))
    }
  }
  doc.fontSize(10)
  h2('Exposition réseau')
  for (const e of f.exposure ?? []) { if (doc.y > 740) doc.addPage(); kv(`${e.port} ${e.name}`, e.open ? (e.risky ? 'joignable - à restreindre' : 'joignable - service public attendu') : 'fermé ou filtré') }
  doc.moveDown(0.6)
  para("Contrôles de lecture seule exécutés avec le compte fourni ; les contrôles « non évalués » nécessitent des droits sudo. Ce rapport ne remplace pas une revue manuelle de la configuration.", MUTED, 8.5)
  return p.finish()
}
