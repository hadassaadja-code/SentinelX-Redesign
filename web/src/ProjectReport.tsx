import React, { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, ENV_FR, SEVS, SEV_FR, fmt, fmtDate } from './api'
import { Empty, Err, Icon, PageHead, Sev, Skeleton, Tabs, useLoad } from './ui'
import { FindingCard } from './Audits'

const VSTATUS: Record<string, { label: string; cls: string }> = { EXPOSED: { label: 'Exposé', cls: 'bad' }, NOTICE: { label: 'À surveiller', cls: 'warn' }, OK: { label: 'Aucun constat', cls: 'ok' }, UNTESTED: { label: 'Non testé', cls: '' } }
const LEVEL_FR: Record<string, string> = { P1: 'P1 · Immédiat', P2: 'P2 · Court terme', P3: 'P3 · Planifié', P4: 'P4 · Amélioration' }
const LEVEL_CLS: Record<string, string> = { P1: 'bad', P2: 'warn', P3: 'run', P4: '' }
const yesNo = (v: any) => (v == null ? <span className="muted">non évalué</span> : v ? 'Oui' : 'Non')
const Kv = ({ k, children }: { k: string; children: React.ReactNode }) => <><dt>{k}</dt><dd>{children}</dd></>

/** Rapport de sécurité d'un projet : vecteurs d'attaque, authentification/autorisation, chiffrement, priorités. */
export function ProjectReport() {
  const { id } = useParams()
  const { data: d, error, reload } = useLoad<any>(() => api(`/projects/${id}/report`), [id])
  const [tab, setTab] = useState('vectors')
  const [filter, setFilter] = useState('')
  if (error) return <><PageHead title="Rapport de sécurité" crumbs={[{ label: 'Projets', to: '/app/projects' }, { label: 'Rapport' }]} /><Err msg={error} /></>
  if (!d) return <><PageHead title="Rapport de sécurité" /><Skeleton kind="cards" n={5} /><div style={{ height: 16 }} /><Skeleton kind="table" /></>
  const exposed = d.vectors.filter((v: any) => v.status === 'EXPOSED')
  const list = d.prioritized.filter((f: any) => !filter || f.vector === filter || f.level === filter || f.applicationId === filter)
  return (
    <>
      <PageHead title={`Rapport de sécurité — ${d.project.name}`} crumbs={[{ label: 'Projets', to: '/app/projects' }, { label: d.project.name }]} sub={<>Recensement des vecteurs d'attaque, authentification et autorisation, chiffrement du trafic et liste de toutes les possibilités d'attaque par priorité. Généré le {fmt(d.generatedAt)} à partir du dernier audit terminé de chaque application.</>}>
        <button className="btn ghost sm" onClick={reload}><Icon name="activity" />Actualiser</button>
        <a className="btn" href={`/api/projects/${id}/report?format=pdf`}><Icon name="file" />Télécharger le PDF</a>
      </PageHead>
      <div className="grid g5">
        <div className="stat"><b style={{ color: d.totals.open ? 'var(--high)' : 'var(--ok)' }}>{d.totals.open}</b><span>Possibilités d'attaque ouvertes</span></div>
        <div className="stat"><b style={{ color: d.totals.byLevel.P1 ? 'var(--crit)' : undefined }}>{d.totals.byLevel.P1}</b><span>Priorité P1 · immédiat</span></div>
        <div className="stat"><b>{d.totals.byLevel.P2}</b><span>Priorité P2 · court terme</span></div>
        <div className="stat"><b style={{ color: exposed.length ? 'var(--high)' : 'var(--ok)' }}>{exposed.length}<span>/{d.vectors.length}</span></b><span>Vecteurs exposés</span></div>
        <div className="stat"><b>{d.coverage.scanned}<span>/{d.coverage.applications}</span></b><span>Applications auditées{d.coverage.activeTested ? ` · ${d.coverage.activeTested} en mode actif` : ''}</span></div>
      </div>
      {d.coverage.unscanned.length > 0 && <div className="note warn" style={{ marginTop: 14 }}>Sans audit terminé : <b>{d.coverage.unscanned.join(', ')}</b>. Lancez un audit pour couvrir ces applications ; les vecteurs les concernant restent « non testés ».</div>}
      {d.coverage.scanned > 0 && d.coverage.activeTested === 0 && <div className="note" style={{ marginTop: 14 }}>Seuls des contrôles passifs ont été exécutés : les vecteurs injection, CORS et redirections ouvertes ne sont pas testés. Déclarez le périmètre « contrôles actifs » dans l'autorisation d'audit pour les couvrir.</div>}

      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'vectors', label: <>Vecteurs d'attaque <span className="badge">{d.vectors.length}</span></> }, { id: 'auth', label: 'Authentification & autorisation' }, { id: 'tls', label: 'Chiffrement du trafic' }, { id: 'all', label: <>Toutes les possibilités par priorité <span className="badge">{d.prioritized.length}</span></> }]} />

      {tab === 'vectors' && (
        <div className="card">
          <h2>Recensement des vecteurs d'attaque</h2>
          <p className="muted small">Chaque vecteur regroupe les constats relevés sur les applications du projet, classés du plus prioritaire au moins prioritaire. Ouvrez un vecteur pour lire le scénario d'attaque et la prévention attendue.</p>
          {d.vectors.map((v: any) => (
            <details key={v.key} className="vector" open={v.status === 'EXPOSED'}>
              <summary>
                <span className={`badge ${VSTATUS[v.status].cls}`}>{VSTATUS[v.status].label}</span>
                <b>{v.label}</b>
                <span className="row" style={{ marginLeft: 'auto', gap: 6 }}>
                  {SEVS.filter((s) => v.bySeverity[s]).map((s) => <span key={s} className={`badge sev ${s}`}>{v.bySeverity[s]} {SEV_FR[s].toLowerCase()}</span>)}
                  {v.findings === 0 && <span className="muted small">{v.status === 'UNTESTED' ? 'aucun audit ne couvre ce vecteur' : 'aucun constat'}</span>}
                </span>
              </summary>
              <div className="vector-body">
                <p>{v.description}</p>
                <dl className="kv">
                  <Kv k="Scénario d'attaque">{v.attack}</Kv>
                  <Kv k="Prévention">{v.mitigation}</Kv>
                  {v.applications.length > 0 && <Kv k="Applications concernées">{v.applications.join(', ')}</Kv>}
                  {v.top.length > 0 && <Kv k="Constats principaux">{v.top.map((t: any) => <div key={t.rank}><span className="muted">#{t.rank}</span> <Sev s={t.severity} /> {t.title} <span className="muted small">— {t.application}</span></div>)}</Kv>}
                </dl>
                {v.findings > 0 && <button className="btn ghost sm" onClick={() => { setFilter(v.key); setTab('all') }}>Voir les {v.findings} constat(s)</button>}
              </div>
            </details>
          ))}
        </div>
      )}

      {tab === 'auth' && (
        <>
          {d.applications.map((a: any) => (
            <div className="card" key={a.id}>
              <div className="row between"><h2>{a.name} <span className="badge">{ENV_FR[a.environment]}</span></h2><span className="muted small mono">{a.url}</span></div>
              {!a.lastScan ? <Empty>Aucun audit terminé pour cette application.</Empty> : (
                <>
                  {a.auth.loginForm == null && !a.auth.api && <div className="note">Inventaire non disponible pour cet audit : relancez un audit pour collecter les points d'entrée d'authentification.</div>}
                  <dl className="kv">
                    <Kv k="Formulaire de connexion (page principale)">{yesNo(a.auth.loginForm)}</Kv>
                    <Kv k="Authentification HTTP">{a.auth.httpAuth ?? 'Non'}</Kv>
                    <Kv k="Fournisseurs externes (SSO / OAuth)">{a.auth.sso.length ? a.auth.sso.join(', ') : <span className="muted">aucun détecté</span>}</Kv>
                    <Kv k="Points d'entrée identifiés">{a.auth.entryPoints.length ? <span className="mono small">{a.auth.entryPoints.join('  ·  ')}</span> : <span className="muted">aucun lien de connexion ou d'administration repéré</span>}</Kv>
                    {a.auth.api && <Kv k="API">{a.auth.api.operations} opération(s) documentée(s), <b>{a.auth.api.secured}</b> protégée(s), <b style={{ color: a.auth.api.unsecured ? 'var(--high)' : undefined }}>{a.auth.api.unsecured}</b> sans exigence d'authentification · schémas : {a.auth.api.schemes.join(', ') || 'aucun'}</Kv>}
                    <Kv k="Vecteurs avec constats ouverts">{[a.auth.issues.auth && 'Authentification', a.auth.issues.authz && 'Autorisation', a.auth.issues.session && 'Sessions et cookies', a.auth.issues.csrf && 'CSRF'].filter(Boolean).join(', ') || <span className="badge ok">Aucun</span>}</Kv>
                  </dl>
                  {a.auth.cookies.length > 0 && (
                    <div className="tablewrap" style={{ marginTop: 12 }}>
                      <table>
                        <thead><tr><th>Cookie</th><th>Rôle</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead>
                        <tbody>{a.auth.cookies.map((c: any) => <tr key={c.name}><td className="mono">{c.name}</td><td>{c.session ? <span className="badge run">session / jeton</span> : <span className="muted">autre</span>}</td><td>{c.secure ? <span className="badge ok">oui</span> : <span className="badge bad">non</span>}</td><td>{c.httpOnly ? <span className="badge ok">oui</span> : <span className="badge bad">non</span>}</td><td>{c.sameSite ? <span className="badge ok">{c.sameSite}</span> : <span className="badge bad">absent</span>}</td></tr>)}</tbody>
                      </table>
                    </div>
                  )}
                </>
              )}
            </div>
          ))}
          <div className="card">
            <h2>Constats liés à l'authentification et à l'autorisation</h2>
            {d.prioritized.filter((f: any) => ['AUTH', 'AUTHZ', 'SESSION', 'CSRF'].includes(f.vector)).length === 0 ? <Empty icon="shield">Aucun constat ouvert sur ces vecteurs.</Empty> : d.prioritized.filter((f: any) => ['AUTH', 'AUTHZ', 'SESSION', 'CSRF'].includes(f.vector)).map((f: any) => <FindingCard key={f.id} f={{ ...f, title: `#${f.rank} ${f.title} — ${f.application}` }} />)}
          </div>
        </>
      )}

      {tab === 'tls' && (
        <>
          {d.applications.map((a: any) => {
            const e = a.encryption
            return (
              <div className="card" key={a.id}>
                <div className="row between"><h2>{a.name} <span className="badge">{ENV_FR[a.environment]}</span></h2><span className="muted small mono">{a.url}</span></div>
                {!a.lastScan ? <Empty>Aucun audit terminé pour cette application.</Empty> : (
                  <dl className="kv">
                    <Kv k="HTTPS">{e.https ? <span className="badge ok">Oui</span> : <span className="badge bad">Non · trafic en clair</span>}{e.finalUrl && <span className="muted small mono"> {e.finalUrl}</span>}</Kv>
                    {e.tls ? (
                      <>
                        <Kv k="Certificat">{e.tls.subject ?? '—'} · émis par {e.tls.issuer ?? '—'} · {e.tls.authorized ? <span className="badge ok">valide</span> : <span className="badge bad">non valide ({e.tls.error})</span>}{e.tls.daysLeft != null && <> · expire dans <b>{e.tls.daysLeft}</b> jour(s) ({fmtDate(e.tls.validTo)})</>}</Kv>
                        <Kv k="Protocole négocié">{e.tls.protocol ?? '—'} · {e.tls.cipher ?? '—'}{e.tls.curve ? ` · ${e.tls.curve}` : e.tls.bits ? ` · RSA ${e.tls.bits} bits` : ''}</Kv>
                        <Kv k="TLS 1.3">{yesNo(e.tls13)}</Kv>
                        <Kv k="HTTP/2 (ALPN)">{e.alpn ?? <span className="muted">non évalué</span>}</Kv>
                      </>
                    ) : e.tlsError ? <Kv k="TLS"><span className="badge bad">sonde en échec</span> {e.tlsError}</Kv> : null}
                    <Kv k="TLS 1.0 / 1.1 encore accepté">{e.legacyTls ? <span className="badge bad">Oui</span> : <span className="badge ok">Non</span>}</Kv>
                    <Kv k="Suite de chiffrement faible">{e.weakCipher ? <span className="badge bad">Oui</span> : <span className="badge ok">Non</span>}</Kv>
                    <Kv k="HSTS">{!e.hsts ? <span className="muted">non évalué</span> : e.hsts.present ? <><span className="badge ok">présent</span> max-age={e.hsts.maxAge}{e.hsts.includeSubDomains && ' · includeSubDomains'}{e.hsts.preload && ' · preload'}</> : <span className="badge bad">absent</span>}</Kv>
                    <Kv k="HTTP redirigé vers HTTPS">{e.httpNotRedirected ? <span className="badge bad">Non</span> : <span className="badge ok">Oui / non applicable</span>}</Kv>
                    <Kv k="Contenu mixte">{e.mixedContent ? <span className="badge bad">Oui</span> : <span className="badge ok">Non</span>}</Kv>
                    {e.dns && <Kv k="CAA (autorités autorisées)">{yesNo(e.dns.caa)}</Kv>}
                  </dl>
                )}
              </div>
            )
          })}
          <div className="card">
            <h2>Constats liés au chiffrement du trafic</h2>
            {d.prioritized.filter((f: any) => f.vector === 'TRANSPORT').length === 0 ? <Empty icon="shield">Aucun constat ouvert sur le chiffrement.</Empty> : d.prioritized.filter((f: any) => f.vector === 'TRANSPORT').map((f: any) => <FindingCard key={f.id} f={{ ...f, title: `#${f.rank} ${f.title} — ${f.application}` }} />)}
          </div>
        </>
      )}

      {tab === 'all' && (
        <div className="card">
          <div className="row between">
            <h2>Toutes les possibilités d'attaque par ordre de priorité</h2>
            <select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filtrer">
              <option value="">Tout ({d.prioritized.length})</option>
              <optgroup label="Priorité">{['P1', 'P2', 'P3', 'P4'].map((l) => <option key={l} value={l}>{LEVEL_FR[l]} ({d.totals.byLevel[l]})</option>)}</optgroup>
              <optgroup label="Vecteur">{d.vectors.filter((v: any) => v.findings).map((v: any) => <option key={v.key} value={v.key}>{v.label} ({v.findings})</option>)}</optgroup>
              <optgroup label="Application">{d.applications.filter((a: any) => a.open).map((a: any) => <option key={a.id} value={a.id}>{a.name} ({a.open})</option>)}</optgroup>
            </select>
          </div>
          <p className="muted small">Priorité = gravité, exposition de l'environnement (production), confirmation, persistance entre audits et criticité du vecteur. <b>P1</b> : corriger immédiatement · <b>P2</b> : sous 30 jours · <b>P3</b> : à planifier · <b>P4</b> : amélioration continue.</p>
          {list.length === 0 ? <Empty icon="shield">Aucun constat ouvert{filter ? ' pour ce filtre' : ''}.</Empty> : list.map((f: any) => (
            <FindingCard key={f.id} f={{ ...f, title: `#${f.rank} ${f.title} — ${f.application}` }}>
              <div className="row small" style={{ marginTop: 8, gap: 8 }}><span className={`badge ${LEVEL_CLS[f.level]}`}>{LEVEL_FR[f.level]}</span><span className="badge">{f.vectorLabel}</span><span className="muted">priorité {f.priority} · {ENV_FR[f.environment]}</span><Link className="small" to={`/app/findings?q=${encodeURIComponent(f.title)}`}>Suivre dans les vulnérabilités</Link></div>
            </FindingCard>
          ))}
        </div>
      )}
    </>
  )
}
