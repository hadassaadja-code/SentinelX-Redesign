import React, { useEffect, useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { api } from './api'
import { Brand, DevLinks, Err, Icon, THEME_FR, themeIcon, useAction, useAuth, useTheme } from './ui'
import { CONTACT, Footer } from './Footer'
import { ScrollProgress, useCountUp, useReveal, useTilt } from './motion'
import { t, useLang } from './i18n'

const ICONS: Record<string, React.ReactNode> = {
  qa: (<><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" /><path d="m9 11 3 3L22 4" /></>),
  security: (<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />),
  perf: (<><path d="M12 14l4-4" /><path d="M3.34 19a10 10 0 1 1 17.32 0" /></>),
  monitor: (<path d="M22 12h-4l-3 9L9 3l-3 9H2" />),
  report: (<><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><path d="M14 2v6h6" /><path d="M16 13H8" /><path d="M16 17H8" /><path d="M10 9H8" /></>),
  org: (<><rect x="4" y="2" width="16" height="20" rx="2" /><path d="M9 22v-4h6v4" /><path d="M8 6h.01M12 6h.01M16 6h.01M8 10h.01M12 10h.01M16 10h.01M8 14h.01M12 14h.01M16 14h.01" /></>),
}
const Tile = ({ k, color }: { k: string; color: string }) => (
  <div className="tile" style={{ ['--c' as any]: color }}>
    <svg viewBox="0 0 24 24" aria-hidden="true">{ICONS[k]}</svg>
  </div>
)

// Contenu factuel : chaque liste reprend des contrôles réellement implémentés (voir README et moteurs server/src/scanners).
const MODULES = [
  { k: 'qa', color: '#2f6bff', title: 'Quality Assurance', text: "Accessibilité des pages, liens cassés, ressources manquantes, structure HTML et formulaires.", points: ['Erreurs JavaScript et console en navigateur réel', 'Accessibilité axe-core, affichage mobile', 'Captures et comparaison visuelle'] },
  { k: 'security', color: '#7a5cff', title: 'Cybersécurité', text: "En-têtes de sécurité, HTTPS et certificat TLS, cookies, fichiers sensibles exposés. Contrôles non destructifs.", points: ['TLS, HSTS, CSP, cookies, SRI', '15 fichiers sensibles, SPF / DMARC / CAA', 'Référence CWE et OWASP sur chaque constat'] },
  { k: 'perf', color: '#f2711c', title: 'Performance', text: "Temps de réponse moyen, P95, P99, débit et taux d'erreur, avec un historique par application.", points: ['TTFB, compression, cache, ressources lourdes', 'Core Web Vitals en navigateur', 'Tests de charge plafonnés avec arrêt automatique'] },
  { k: 'monitor', color: '#1f9d63', title: 'Monitoring', text: "Surveillance de disponibilité à fréquence réglable, incidents regroupés et alertes.", points: ['Code attendu, mot-clé, temps maximal', 'Seuil d\'échecs consécutifs, fenêtres de maintenance', 'Disponibilité 24 h / 7 j / 30 j, certificats'] },
  { k: 'report', color: '#d946a8', title: 'Rapports', text: "Rapports PDF, JSON, CSV et SARIF par campagne, rapport de sécurité par projet, comparaison entre deux audits.", points: ['Vecteurs d\'attaque classés par priorité', 'Synthèse d\'organisation par période', 'Liens de partage à durée limitée'] },
  { k: 'org', color: '#0ea5b7', title: 'Multi-organisation', text: "Chaque entreprise dispose d'un espace isolé, de rôles et de quotas selon sa formule.", points: ['Isolation imposée au niveau de la base', '4 rôles, 2FA, sessions révocables', 'Journal des actions'] },
]

const MENU = [
  { label: 'Modules', href: '#modules' },
  { label: 'Sécurité', href: '#module-security' },
  { label: 'Performance', href: '#module-perf' },
  { label: 'Monitoring', href: '#module-monitor' },
  { label: 'Rapports', href: '#module-report' },
  { label: 'Contact', href: '#contact' },
]

const FACTS = [
  { n: 5, label: 'modules d\'audit', sub: 'QA, sécurité, API, performance, charge' },
  { n: 15, label: 'vecteurs d\'attaque recensés', sub: 'dans le rapport de sécurité par projet' },
  { n: 4, label: 'formats de rapport', sub: 'PDF, JSON, CSV, SARIF' },
  { n: 3, label: 'navigateurs de test', sub: 'Chromium, Firefox, WebKit' },
]

const STEPS = [
  { t: 'Déclarez vos applications', d: 'Créez un projet, ajoutez chaque site ou API avec son environnement, son périmètre de chemins et sa planification.' },
  { t: 'Autorisez l\'audit', d: 'Signez la déclaration de propriété ou d\'autorisation, choisissez le périmètre : passif, actif non destructif, test de charge.' },
  { t: 'Lancez et suivez', d: 'Profil standard, approfondi ou charge ; progression en direct, annulation possible, résultats dédoublonnés entre campagnes.' },
  { t: 'Corrigez et surveillez', d: 'Qualifiez, assignez et commentez chaque constat, comparez deux audits, activez le monitoring et les alertes.' },
]

const COVERAGE = [
  { t: 'Transport et TLS', items: ['Certificat, expiration, chaîne', 'TLS 1.0 / 1.1 encore accepté, TLS 1.3', 'Suites faibles, HSTS, contenu mixte'] },
  { t: 'En-têtes et cookies', items: ['CSP analysée directive par directive', 'Clickjacking, MIME, Referrer, Permissions', 'Secure, HttpOnly, SameSite, préfixe __Host-'] },
  { t: 'Exposition', items: ['.git, .env, sauvegardes, phpinfo, actuator', 'Listage de répertoires, robots.txt', 'Traces d\'erreur, versions divulguées'] },
  { t: 'Contrôles actifs (sur autorisation)', items: ['CORS, méthodes HTTP, TRACE', 'Réflexion non échappée, signatures d\'erreur SQL', 'Redirections ouvertes, limitation de débit'] },
  { t: 'API (OWASP API Top 10)', items: ['OpenAPI importée ou découverte', 'Authentification réellement appliquée', 'Données sensibles, mass assignment, limites'] },
  { t: 'QA et performance', items: ['Liens, ressources, formulaires, page 404', 'axe-core, Core Web Vitals, captures', 'P50 à P99, TTFB, budget de performance'] },
]

const FAQ = [
  { q: 'Puis-je auditer n\'importe quel site ?', a: 'Non. Aucun audit n\'est lancé sans déclaration explicite : vous attestez être propriétaire de la cible ou détenir une autorisation écrite. La déclaration est journalisée avec votre identité et la date, et la propriété du domaine peut être vérifiée par DNS, fichier ou balise meta.' },
  { q: 'Les contrôles peuvent-ils endommager mon application ?', a: 'Les contrôles par défaut sont passifs (lecture seule). Les contrôles actifs sont non destructifs (marqueur inoffensif, apostrophe, en-tête Origin) et exigent une autorisation spécifique. Les tests de charge sont plafonnés par la formule et s\'arrêtent automatiquement si la cible se dégrade.' },
  { q: 'Que contient un rapport ?', a: 'Scores, constats avec preuve, recommandation, référence CWE et OWASP, résultats des tests, métriques, comparaison avec l\'audit précédent. Formats PDF, JSON, CSV et SARIF, plus un rapport de sécurité par projet qui classe toutes les possibilités d\'attaque par priorité.' },
  { q: 'Mes données sont-elles isolées des autres organisations ?', a: 'Oui. L\'isolation est imposée au niveau de l\'ORM : toute requête d\'une session est filtrée sur son organisation. Un utilisateur peut appartenir à plusieurs organisations avec un rôle par organisation.' },
  { q: 'Comment fonctionne le monitoring ?', a: 'Des vérifications périodiques (code attendu, mot-clé, temps maximal) avec un seuil d\'échecs consécutifs avant incident, des fenêtres de maintenance, la surveillance des certificats et des alertes dans l\'application, par e-mail ou webhook.' },
]

const PREVIEW_ROWS = [
  ['En-têtes de sécurité manquants', 'HIGH', 'Élevée'],
  ['Certificat TLS valide', 'ok', 'Conforme'],
  ['2 liens cassés détectés', 'MEDIUM', 'Moyenne'],
]

function Fact({ n, label, sub }: { n: number; label: string; sub: string }) {
  const v = useCountUp(n, 900)
  return <div className="fact reveal"><b>{Math.round(v ?? 0)}</b><span>{t(label)}</span><small>{t(sub)}</small></div>
}

function ModuleCard({ m }: { m: (typeof MODULES)[number] }) {
  const tilt = useTilt()
  return (
    <article className={`card modcard ${tilt.className}`} id={`module-${m.k}`} tabIndex={0} onPointerMove={tilt.onPointerMove} onPointerLeave={tilt.onPointerLeave}>
      <Tile k={m.k} color={m.color} />
      <h2>{t(m.title)}</h2>
      <p className="muted">{t(m.text)}</p>
      <div className="modmore" aria-hidden={false}><ul className="modpoints">{m.points.map((p) => <li key={p}><Icon name="check" />{t(p)}</li>)}</ul></div>
    </article>
  )
}

export function Landing() {
  const { me } = useAuth()
  const [theme, toggle] = useTheme()
  const { lang, setLang } = useLang()
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const modules = needle ? MODULES.filter((m) => (m.title + ' ' + m.text + ' ' + m.points.join(' ')).toLowerCase().includes(needle)) : MODULES
  const initials = me ? String(me.user.name ?? '?').split(/\s+/).map((s: string) => s[0]).join('').slice(0, 2).toUpperCase() : ''
  const root = useReveal<HTMLDivElement>([modules.length])
  const [heroIn, setHeroIn] = useState(false)
  useEffect(() => { const t = requestAnimationFrame(() => setHeroIn(true)); return () => cancelAnimationFrame(t) }, [])
  const score = useCountUp(heroIn ? 86 : 0, 1100)
  return (
    <>
    <ScrollProgress />
    <div className={'pub' + (heroIn ? ' hero-in' : '')} ref={root}>
      <header className="pubhead">
        <Brand />
        <nav className="pubmenu" aria-label="Menu principal">
          {MENU.map((m) => <a key={m.href} href={m.href}>{t(m.label)}</a>)}
        </nav>
        <form className="pubsearch" role="search" onSubmit={(e) => { e.preventDefault(); document.getElementById('modules')?.scrollIntoView({ behavior: 'smooth' }) }}>
          <input type="search" placeholder={t('Rechercher un module…')} aria-label={t('Rechercher un module')} value={q} onChange={(e) => setQ(e.target.value)} />
          <button type="submit" aria-label="Rechercher" onClick={(e) => { const input = e.currentTarget.previousElementSibling as HTMLInputElement | null; if (input && document.activeElement !== input && !q.trim()) { e.preventDefault(); input.focus() } }}><Icon name="search" /></button>
        </form>
        <div className="pubhead-right">
          <a className="chip" href={`mailto:${CONTACT.email}`}>{t('Support en ligne')}</a>
          <button type="button" className="iconbtn lang" onClick={() => setLang(lang === 'fr' ? 'en' : 'fr')} title={t('Changer de langue')} aria-label={t('Changer de langue')}><span className="langcode">{lang === 'fr' ? 'EN' : 'FR'}</span></button>
          <button type="button" className="iconbtn" onClick={toggle} title={`Thème : ${THEME_FR[theme]} (cliquer pour changer)`} aria-label="Changer de thème"><Icon name={themeIcon(theme)} /></button>
          {me ? (
            <Link className="pubuser" to="/app" title="Ouvrir mon espace"><span className="name">{me.user.name}</span><span className="avatar">{initials}</span></Link>
          ) : (
            <>
              <Link className="pubuser" to="/login"><span className="name">{t('Connexion')}</span></Link>
              <Link className="btn" to="/register">{t('Créer un compte')}</Link>
            </>
          )}
        </div>
      </header>

      <section className="hero">
        <div className="hero-copy">
          <span className="eyebrow h-item" style={{ ['--i' as any]: 0 }}>{t('Plateforme SaaS · QA · Cybersécurité · Performance')}</span>
          <h1 className="h-item" style={{ ['--i' as any]: 1 }}>{t('Qualité, sécurité et performance de vos applications, ')}<em>{t('au même endroit')}</em>.</h1>
          <p className="lead h-item" style={{ ['--i' as any]: 2 }}>{t("SentinelX audite vos sites et API, centralise les résultats et suit les corrections. Chaque constat est accompagné de sa preuve et d'une recommandation.")}</p>
          <div className="row h-item" style={{ ['--i' as any]: 3 }}>
            <Link className="btn lg" to={me ? '/app' : '/register'}>{t('Démarrer un audit')}</Link>
            <a className="btn ghost lg" href="#how">{t('Comment ça marche')}</a>
          </div>
          <p className="hero-note h-item" style={{ ['--i' as any]: 4 }}>{t('Audits uniquement sur des cibles autorisées · contrôles non destructifs · rapports PDF, JSON, CSV, SARIF')}</p>
        </div>

        <div className="preview h-item" style={{ ['--i' as any]: 3 }} aria-label="Exemple de rapport d'audit">
          <div className="preview-top">
            <b>{t("Rapport d'audit")}</b>
            <span className="badge run">{t('Exemple')}</span>
          </div>
          <div className="preview-grid">
            <div className="score" style={{ ['--v' as any]: Math.round(score ?? 0) }}>{Math.round(score ?? 0)}</div>
            <div>
              {[
                ['Critique', 1, '#e5484d', 12],
                ['Élevée', 3, '#f2711c', 36],
                ['Moyenne', 5, '#d99a06', 60],
                ['Faible', 8, '#3b82f6', 100],
              ].map(([label, n, c, w], i) => (
                <div className="sevrow" key={label as string}>
                  <span>{t(label as string)}</span>
                  <div className="bar"><i className="grow" style={{ width: `${w}%`, ['--c' as any]: c, ['--i' as any]: i }} /></div>
                  <b>{n}</b>
                </div>
              ))}
            </div>
          </div>
          <div className="preview-list">
            {PREVIEW_ROWS.map(([t0, k, l], i) => (
              <div key={t0} className="p-item" style={{ ['--i' as any]: i }}>{t(t0)} <span className={k === 'ok' ? 'badge ok' : `badge sev ${k}`}>{t(l)}</span></div>
            ))}
          </div>
          <div className="float-card p-item" style={{ ['--i' as any]: 4 }}>
            <div className="ico">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{ICONS.monitor}</svg>
            </div>
            <div><b>{t('Application disponible')}</b><div className="muted small">{t('Réponse moyenne : 182 ms')}</div></div>
          </div>
        </div>
      </section>

      <section className="facts" aria-label="Chiffres clés de la plateforme">
        {FACTS.map((f, i) => <div key={f.label} style={{ ['--i' as any]: i }} className="fact-wrap"><Fact {...f} /></div>)}
      </section>

      <section id="how" className="how">
        <div className="section-head reveal">
          <span className="eyebrow">{t('Comment ça marche')}</span>
          <h2 className="section-title">{t('Quatre étapes, du périmètre à la correction')}</h2>
          <p className="section-sub">{t("Le parcours est le même pour un site vitrine, une application métier ou une API.")}</p>
        </div>
        <ol className="steps">
          {STEPS.map((s, i) => (
            <li key={s.t} className="step reveal" style={{ ['--i' as any]: i }}>
              <span className="step-n">0{i + 1}</span>
              <h3>{t(s.t)}</h3>
              <p className="muted">{t(s.d)}</p>
            </li>
          ))}
        </ol>
      </section>

      <section id="modules">
        <div className="section-head reveal">
          <span className="eyebrow">{t('Modules')}</span>
          <h2 className="section-title">{t("Tout ce qu'il faut pour suivre vos applications")}</h2>
          <p className="section-sub">{t('Six modules, un seul tableau de bord, des résultats clairs avec la preuve et la correction à appliquer.')}</p>
        </div>
        {needle && modules.length === 0 && <p className="muted">Aucun module ne correspond à « {q} ».</p>}
        <div className="grid modgrid">
          {modules.map((m, i) => <div key={m.k} style={{ ['--i' as any]: i % 3 }} className="mod-wrap reveal"><ModuleCard m={m} /></div>)}
        </div>
      </section>

      <section id="coverage" className="coverage">
        <div className="section-head reveal">
          <span className="eyebrow">{t('Périmètre')}</span>
          <h2 className="section-title">{t('Ce que couvre un audit')}</h2>
          <p className="section-sub">{t('Des contrôles concrets, chacun rattaché à une référence CWE ou OWASP, avec la preuve dans le rapport.')}</p>
        </div>
        <div className="grid g3">
          {COVERAGE.map((c, i) => (
            <div key={c.t} className="cov reveal" style={{ ['--i' as any]: i % 3 }}>
              <h3>{t(c.t)}</h3>
              <ul>{c.items.map((it) => <li key={it}>{t(it)}</li>)}</ul>
            </div>
          ))}
        </div>
      </section>

      <section id="faq" className="faq">
        <div className="section-head reveal">
          <span className="eyebrow">{t('Questions fréquentes')}</span>
          <h2 className="section-title">{t('Autorisation, sécurité des contrôles, données')}</h2>
        </div>
        <div className="faq-list">
          {FAQ.map((f, i) => (
            <details key={f.q} className="faq-item reveal" style={{ ['--i' as any]: i }}>
              <summary>{t(f.q)}<Icon name="plus" /></summary>
              <p>{t(f.a)}</p>
            </details>
          ))}
        </div>
      </section>

      <section className="cta-band reveal" aria-label="Commencer">
        <div>
          <h2>{t('Prêt à auditer votre première application ?')}</h2>
          <p>{t("Créez votre organisation, déclarez une application dont vous êtes responsable et lancez un audit en mode démonstration.")}</p>
        </div>
        <div className="row">
          <Link className="btn lg" to={me ? '/app' : '/register'}>{me ? t('Ouvrir mon espace') : t('Créer un compte')}</Link>
          <a className="btn ghost lg" href={`mailto:${CONTACT.email}`}>{t('Nous contacter')}</a>
        </div>
      </section>
    </div>
    <Footer />
    </>
  )
}

/** Cadre des pages de connexion et d'inscription : volet de marque à gauche sur grand écran, formulaire à droite. */
function AuthFrame({ title, intro, children, foot }: { title: string; intro: string; children: React.ReactNode; foot: React.ReactNode }) {
  return (
    <div className="auth-split">
      <aside className="auth-side" aria-hidden="true">
        <Brand />
        <h2>{t('Auditez, prouvez, corrigez.')}</h2>
        <ul>
          <li><Icon name="check" />{t('Constats avec preuve, recommandation et référence CWE / OWASP')}</li>
          <li><Icon name="check" />{t('Aucun audit sans autorisation explicite et journalisée')}</li>
          <li><Icon name="check" />{t('Espace isolé par organisation, 4 rôles, 2FA')}</li>
        </ul>
      </aside>
      <div className="auth">
        <div className="auth-brand"><Brand /></div>
        <div className="card">
          <h1>{t(title)}</h1>
          <p className="muted">{t(intro)}</p>
          {children}
        </div>
        <p className="muted">{foot}</p>
      </div>
    </div>
  )
}

export function Login() {
  const { me, reload } = useAuth()
  const nav = useNavigate()
  const { error, busy, run } = useAction()
  const [f, setF] = useState({ email: '', password: '' })
  const [ticket, setTicket] = useState('')
  const [code, setCode] = useState('')
  if (me && !me.mfaRequired) return <Navigate to="/app" replace />
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    let r: any
    if (await run(async () => { r = await api('/auth/login', { method: 'POST', body: f }) })) {
      if (r?.mfaRequired) return setTicket(r.ticket)
      await reload()
      nav('/app')
    }
  }
  const submitMfa = async (e: React.FormEvent) => {
    e.preventDefault()
    if (await run(() => api('/auth/login/mfa', { method: 'POST', body: { ticket, code } }))) {
      await reload()
      nav('/app')
    }
  }
  if (ticket) {
    return (
      <AuthFrame title="Vérification en deux étapes" intro="Saisissez le code à 6 chiffres de votre application d'authentification, ou un code de récupération." foot={<>{t('Pas encore de compte ?')} <Link to="/register">{t('Créer une organisation')}</Link></>}>
        <Err msg={error} />
        <form onSubmit={submitMfa}>
          <label className="f">{t('Code')}<input autoFocus required inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <button className={'btn' + (busy ? ' busy' : '')} disabled={busy}>{t('Valider')}</button>
          <button type="button" className="btn ghost" onClick={() => { setTicket(''); setCode('') }}>{t('Retour')}</button>
        </form>
      </AuthFrame>
    )
  }
  return (
    <AuthFrame title="Connexion" intro="Accédez à l'espace de votre organisation." foot={<>{t('Pas encore de compte ?')} <Link to="/register">{t('Créer une organisation')}</Link></>}>
      <Err msg={error} />
      <form onSubmit={submit}>
        <label className="f">{t('Adresse e-mail')}<input type="email" required autoComplete="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></label>
        <label className="f">{t('Mot de passe')}<input type="password" required autoComplete="current-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
        <button className={'btn' + (busy ? ' busy' : '')} disabled={busy}>{t('Se connecter')}</button>
      </form>
      <p className="muted small" style={{ marginTop: 14, marginBottom: 0 }}><Link to="/forgot-password">{t('Mot de passe oublié ?')}</Link></p>
    </AuthFrame>
  )
}

export function Register() {
  const { me, reload } = useAuth()
  const nav = useNavigate()
  const { error, busy, run } = useAction()
  const [f, setF] = useState({ name: '', orgName: '', email: '', password: '' })
  const [links, setLinks] = useState<any>(null)
  if (me && !links) return <Navigate to="/app" replace />
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value })
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    let r: any
    if (await run(async () => { r = await api('/auth/register', { method: 'POST', body: f }) })) {
      await reload()
      if (r?.devLinks) setLinks(r.devLinks)
      else nav('/app/projects')
    }
  }
  if (links) {
    return (
      <AuthFrame title="Compte créé" intro="Un e-mail de confirmation vous a été adressé." foot={<>{t('Déjà inscrit ?')} <Link to="/login">{t('Se connecter')}</Link></>}>
        <DevLinks links={links} />
        <Link className="btn" to="/app/projects">{t('Ouvrir mon espace')}</Link>
      </AuthFrame>
    )
  }
  return (
    <AuthFrame title="Créer votre espace" intro="Vous serez administrateur de l'organisation créée." foot={<>{t('Déjà inscrit ?')} <Link to="/login">{t('Se connecter')}</Link></>}>
      <Err msg={error} />
      <form onSubmit={submit}>
        <label className="f">{t('Votre nom')}<input required value={f.name} onChange={set('name')} autoComplete="name" /></label>
        <label className="f">{t("Nom de l'organisation")}<input required value={f.orgName} onChange={set('orgName')} autoComplete="organization" /></label>
        <label className="f">{t('Adresse e-mail')}<input type="email" required value={f.email} onChange={set('email')} autoComplete="email" /></label>
        <label className="f">{t('Mot de passe')}<input type="password" required minLength={10} value={f.password} onChange={set('password')} autoComplete="new-password" /><span className="hint">{t('10 caractères minimum, deux types de caractères, sans votre nom ni votre e-mail.')}</span></label>
        <button className={'btn' + (busy ? ' busy' : '')} disabled={busy}>{t('Créer le compte')}</button>
      </form>
    </AuthFrame>
  )
}
