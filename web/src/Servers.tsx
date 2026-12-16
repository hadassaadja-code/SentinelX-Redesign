import React, { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, SEVS, SEV_FR, fmt, fmtDate } from './api'
import { CopyBtn, Empty, Err, Guide, Help, Icon, Modal, PageHead, Sev, Skeleton, Tabs, useAction, useAuth, useCan, useLoad } from './ui'
import { PlainBox } from './Audits'
import { t } from './i18n'

const CAT_FR: Record<string, string> = { SYSTEM: 'Système', UPDATES: 'Mises à jour', SSH: 'SSH', NETWORK: 'Réseau', EXPOSURE: 'Exposition', ACCOUNTS: 'Comptes', HARDENING: 'Durcissement', RESOURCES: 'Ressources' }
const STATUS: Record<string, { label: string; cls: string }> = { PASS: { label: 'Conforme', cls: 'ok' }, FAIL: { label: 'À corriger', cls: 'bad' }, INFO: { label: 'Info', cls: '' }, SKIP: { label: 'Non évalué', cls: 'warn' } }
const EMPTY_FORM = { name: '', host: '', port: 22, username: 'root', authType: 'KEY', credential: '', passphrase: '', description: '', projectId: '' }

export function Servers() {
  const { me } = useAuth()
  const can = useCan()
  const act = useAction()
  const [params, setParams] = useSearchParams()
  const { data, error, reload } = useLoad<any[]>(() => api('/servers'))
  const projects = useLoad<any[]>(() => api('/projects'))
  const [form, setForm] = useState<any>(null) // null | {…} (création) | {id, …} (modification)
  const [authFor, setAuthFor] = useState<any>(null)
  const [auditId, setAuditId] = useState<string | null>(params.get('audit'))
  const [testMsg, setTestMsg] = useState<Record<string, any>>({})
  const refresh = () => reload()
  const set = (k: string) => (e: any) => setForm({ ...form, [k]: e.target.value })
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const body = { ...form }
    if (form.id) { delete body.id; if (!body.credential) delete body.credential }
    if (await act.run(() => api(form.id ? `/servers/${form.id}` : '/servers', { method: form.id ? 'PATCH' : 'POST', body }), { success: form.id ? 'Serveur mis à jour.' : 'Serveur enregistré. Testez la connexion, puis déclarez votre responsabilité.' })) { setForm(null); refresh() }
  }
  const test = async (s: any) => {
    setTestMsg({ ...testMsg, [s.id]: { busy: true } })
    const r = await api(`/servers/${s.id}/test`, { method: 'POST' }).catch((e) => ({ ok: false, detail: e.message }))
    setTestMsg({ ...testMsg, [s.id]: r })
    refresh()
  }
  const launch = async (s: any) => {
    let id = ''
    if (await act.run(async () => { id = (await api(`/servers/${s.id}/audit`, { method: 'POST' })).id }, { success: 'Audit du serveur lancé.' })) { setAuditId(id); setParams({ audit: id }); refresh() }
  }
  return (
    <>
      <PageHead title={t('Serveurs et infrastructure')} sub={t('Audit de configuration de vos serveurs par SSH (lecture seule) : système, mises à jour, service SSH et clés autorisées, pare-feu, services exposés, comptes, durcissement, ressources, conteneurs.')}>
        {can.manage && <button className="btn" onClick={() => setForm({ ...EMPTY_FORM, projectId: projects.data?.[0]?.id ?? '' })}><Icon name="plus" />Ajouter un serveur</button>}
      </PageHead>
      <Err msg={error || act.error} />
      {data && (
        <Guide title="Parcours" steps={[
          { label: 'Déclarer un serveur', done: data.length > 0, hint: "Indiquez l'adresse (nom d'hôte ou IP), le port SSH, l'utilisateur et la clé privée ou le mot de passe. Les identifiants sont chiffrés et jamais réaffichés." },
          { label: 'Tester la connexion', done: data.some((s) => s.lastStatus === 'OK'), hint: 'Le test ouvre une session SSH et exécute une commande inoffensive (id, uname). Autorisez l\'adresse IP de la plateforme sur le serveur si nécessaire.' },
          { label: 'Déclarer la responsabilité', done: data.some((s) => s.authorized), hint: 'Comme pour les applications : vous attestez être responsable du serveur ou détenir une autorisation écrite ; la déclaration est journalisée.' },
          { label: 'Lancer un audit', done: data.some((s) => s.auditCount > 0), hint: "L'audit dure une à deux minutes. Un compte avec sudo sans mot de passe permet d'évaluer aussi /etc/shadow, le pare-feu et la configuration SSH complète." },
        ]} />
      )}
      <div className="note small">L'audit se connecte en SSH avec vos identifiants et n'exécute que des <b>lectures</b> : configuration du système et du service SSH, mises à jour, pare-feu, services, comptes, ressources, conteneurs, puis analyse des journaux récents (authentification, accès web, bannissements, noyau) pour en déduire les vecteurs d'attaque observés et les mesures à prendre. Aucune modification n'est faite sur le serveur.</div>
      <div className="card">
        {!data ? <Skeleton kind="table" n={4} /> : data.length === 0 ? <Empty icon="globe" action={can.manage ? <button className="btn sm" onClick={() => setForm({ ...EMPTY_FORM, projectId: projects.data?.[0]?.id ?? '' })}><Icon name="plus" />Ajouter un serveur</button> : undefined}>Aucun serveur déclaré. Ajoutez un serveur dont vous êtes responsable pour auditer sa configuration.</Empty> : (
          <div className="tablewrap"><table>
            <thead><tr><th>Serveur</th><th>Accès</th><th>Responsabilité</th><th>Dernier audit</th><th></th></tr></thead>
            <tbody>
              {data.map((s) => (
                <tr key={s.id}>
                  <td><b>{s.name}</b><div className="muted small mono">{s.host}:{s.port}</div><div className="muted small">{s.project?.name}{s.description && ` · ${s.description}`}</div></td>
                  <td className="small">{s.username} · {s.authType === 'KEY' ? 'clé SSH' : 'mot de passe'}<div>{s.lastStatus === 'OK' ? <span className="badge ok">connexion vérifiée</span> : s.lastStatus === 'ERROR' ? <span className="badge bad">connexion en échec</span> : <span className="badge">non testée</span>}{s.lastCheckedAt && <span className="muted small"> · {fmt(s.lastCheckedAt)}</span>}</div>{testMsg[s.id] && !testMsg[s.id].busy && <div className={'small ' + (testMsg[s.id].ok ? 'trend-up' : 'trend-down')}>{testMsg[s.id].detail}</div>}</td>
                  <td>{s.authorized ? <><span className={`badge ${s.authorizationExpires && new Date(s.authorizationExpires) < new Date() ? 'bad' : 'ok'}`}>{s.authorizationExpires && new Date(s.authorizationExpires) < new Date() ? 'Expirée' : `Déclarée le ${fmtDate(s.authorizedAt)}`}</span>{s.authorizationExpires && <div className="muted small">jusqu'au {fmtDate(s.authorizationExpires)}</div>}</> : <span className="badge bad">Non déclarée</span>}</td>
                  <td>{s.lastAudit ? <><b>{s.lastAudit.status === 'DONE' ? `${s.lastAudit.score}/100` : s.lastAudit.status === 'RUNNING' ? <span className="badge run"><span className="spin" />en cours</span> : <span className="badge bad">échec</span>}</b><div className="muted small">{fmt(s.lastAudit.createdAt)} · <a href="#audit" onClick={(e) => { e.preventDefault(); setAuditId(s.lastAudit.id); setParams({ audit: s.lastAudit.id }) }}>détail</a></div>{s.lastAudit.error && <div className="small trend-down">{s.lastAudit.error}</div>}</> : <span className="muted">—</span>}</td>
                  <td><div className="row" style={{ justifyContent: 'flex-end' }}>
                    {can.manage && <button className="btn ghost sm" disabled={testMsg[s.id]?.busy} onClick={() => test(s)}>{testMsg[s.id]?.busy ? <><span className="spin" />Test…</> : 'Tester la connexion'}</button>}
                    {can.has('application.authorize') && <button className="btn ghost sm" onClick={() => setAuthFor(s)}>{s.authorized ? 'Responsabilité' : 'Déclarer la responsabilité'}</button>}
                    {s.authorized && can.operate && <button className="btn sm" onClick={() => launch(s)} disabled={s.lastAudit?.status === 'RUNNING'}><Icon name="play" />Auditer</button>}
                    {can.manage && <button className="btn ghost sm" onClick={() => setForm({ id: s.id, name: s.name, host: s.host, port: s.port, username: s.username, authType: s.authType, credential: '', passphrase: '', description: s.description, projectId: s.projectId })}>Modifier</button>}
                    {can.manage && <button className="btn danger sm" onClick={() => window.confirm(`Supprimer le serveur « ${s.name} » et ses audits ?`) && act.run(() => api(`/servers/${s.id}`, { method: 'DELETE' }), { success: 'Serveur supprimé.' }).then((ok) => ok && refresh())}>Supprimer</button>}
                  </div></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
      {auditId && <AuditPanel id={auditId} onClose={() => { setAuditId(null); setParams({}) }} onDone={refresh} />}

      {form && (
        <Modal title={form.id ? `Modifier le serveur — ${form.name}` : 'Ajouter un serveur'} onClose={() => setForm(null)} wide>
          <form onSubmit={save} className="row" style={{ alignItems: 'flex-start' }}>
            <label className="f">Nom<input required value={form.name} onChange={set('name')} placeholder="Serveur web production" /></label>
            <label className="f"><span>Projet <Help text="Le serveur est rattaché à un projet, comme les applications, pour le rapport de sécurité par projet." /></span><select required value={form.projectId} onChange={set('projectId')}><option value="">—</option>{(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
            <label className="f" style={{ flexGrow: 2 }}><span>Adresse <Help text="Nom d'hôte ou adresse IP publique du serveur, sans http://. Les adresses privées (10.x, 192.168.x…) ne sont acceptées qu'en mode laboratoire." /></span><input required value={form.host} onChange={set('host')} placeholder="srv1.exemple.com ou 203.0.113.10" /></label>
            <label className="f" style={{ maxWidth: 120 }}>Port SSH<input type="number" min={1} max={65535} value={form.port} onChange={set('port')} /></label>
            <label className="f"><span>Utilisateur <Help text="Compte Linux utilisé pour la connexion. Un compte disposant de sudo sans mot de passe permet d'évaluer /etc/shadow, le pare-feu et sshd -T ; sinon ces contrôles sont marqués « non évalués »." /></span><input required value={form.username} onChange={set('username')} /></label>
            <label className="f"><span>Authentification <Help text="Clé SSH recommandée : collez la clé privée (PEM ou OpenSSH) dédiée à l'audit, idéalement en lecture seule. Elle est chiffrée (AES-256-GCM) avant stockage et n'est jamais réaffichée." /></span><select value={form.authType} onChange={set('authType')}><option value="KEY">Clé privée SSH</option><option value="PASSWORD">Mot de passe</option></select></label>
            {form.authType === 'KEY' ? (
              <>
                <label className="f" style={{ flexBasis: '100%' }}>Clé privée {form.id && <span className="muted">(laisser vide pour conserver la clé actuelle)</span>}<textarea rows={6} value={form.credential} onChange={set('credential')} placeholder={'-----BEGIN OPENSSH PRIVATE KEY-----\n…\n-----END OPENSSH PRIVATE KEY-----'} required={!form.id} spellCheck={false} /><span className="hint">Générer une clé dédiée : ssh-keygen -t ed25519 -f sentinelx_audit -C "sentinelx-audit", puis ajouter sentinelx_audit.pub dans ~/.ssh/authorized_keys du compte d'audit.</span></label>
                <label className="f" style={{ maxWidth: 300 }}>Phrase de passe de la clé (si définie)<input type="password" value={form.passphrase} onChange={set('passphrase')} autoComplete="new-password" /></label>
              </>
            ) : (
              <label className="f" style={{ maxWidth: 320 }}>Mot de passe {form.id && <span className="muted">(laisser vide pour conserver)</span>}<input type="password" value={form.credential} onChange={set('credential')} required={!form.id} autoComplete="new-password" /><span className="hint">Préférez une clé : les mots de passe SSH sont eux-mêmes un constat de l'audit.</span></label>
            )}
            <label className="f" style={{ flexBasis: '100%' }}>Description (facultatif)<input value={form.description} onChange={set('description')} placeholder="Rôle, hébergeur, environnement…" /></label>
            <div className="row" style={{ flexBasis: '100%' }}>
              <button className={'btn' + (act.busy ? ' busy' : '')} disabled={act.busy}>{form.id ? 'Enregistrer' : 'Ajouter le serveur'}</button>
              <button type="button" className="btn ghost" onClick={() => setForm(null)}>Annuler</button>
            </div>
          </form>
        </Modal>
      )}

      {authFor && (
        <Modal title={`Déclaration de responsabilité — ${authFor.name}`} onClose={() => setAuthFor(null)}>
          <AuthorizeServer s={authFor} me={me} onDone={() => { setAuthFor(null); refresh() }} />
        </Modal>
      )}
    </>
  )
}

function AuthorizeServer({ s, me, onDone }: { s: any; me: any; onDone: () => void }) {
  const act = useAction()
  const [declared, setDeclared] = useState(false)
  const [months, setMonths] = useState(12)
  return (
    <>
      <Guide steps={[{ label: 'Lire le périmètre', done: true }, { label: 'Signer la déclaration', done: declared, hint: 'Cochez la déclaration : elle est journalisée avec votre identité et la date, comme pour les applications.' }, { label: 'Confirmer', done: s.authorized && declared }]} />
      <p className="small">L'audit ouvre une session SSH sur <b>{s.host}:{s.port}</b> avec le compte <b>{s.username}</b>, exécute uniquement des commandes de lecture, et teste la joignabilité de 16 ports usuels depuis la plateforme. Aucun fichier n'est modifié, aucun service redémarré.</p>
      <Err msg={act.error} />
      <label className="chk"><input type="checkbox" checked={declared} onChange={(e) => setDeclared(e.target.checked)} /><span>Je déclare être responsable du serveur <b>{s.host}</b> (ou détenir une autorisation écrite de son responsable) et autoriser SentinelX à s'y connecter avec les identifiants fournis pour en auditer la configuration.</span></label>
      <label className="f" style={{ maxWidth: 240, marginTop: 10 }}><span>Durée de validité <Help text="À l'expiration, les audits sont bloqués jusqu'au renouvellement." /></span><select value={months} onChange={(e) => setMonths(Number(e.target.value))}>{[1, 3, 6, 12, 24].map((m) => <option key={m} value={m}>{m} mois</option>)}</select></label>
      <div className="row" style={{ marginTop: 14 }}>
        <button className={'btn' + (act.busy ? ' busy' : '')} disabled={!declared || act.busy} onClick={async () => { if (await act.run(() => api(`/servers/${s.id}/authorize`, { method: 'POST', body: { declaration: true, months } }), { success: 'Déclaration enregistrée et journalisée.' })) onDone() }}>Confirmer</button>
        {s.authorized && <button className="btn danger" onClick={async () => { if (window.confirm('Révoquer la déclaration ? Les audits seront bloqués.') && (await act.run(() => api(`/servers/${s.id}/revoke-authorization`, { method: 'POST' })))) onDone() }}>Révoquer</button>}
      </div>
      <p className="muted small" style={{ marginTop: 10 }}>Signataire : {me.user.name} ({me.user.email}).</p>
    </>
  )
}

function AuditPanel({ id, onClose, onDone }: { id: string; onClose: () => void; onDone: () => void }) {
  const { data: a, error, reload } = useLoad<any>(() => api(`/servers/audits/${id}`), [id])
  const [tab, setTab] = useState('findings')
  const running = a?.status === 'RUNNING'
  useEffect(() => {
    if (!running) return
    const t = setInterval(reload, 2500)
    return () => clearInterval(t)
  }, [running, reload])
  useEffect(() => { if (a && a.status !== 'RUNNING') onDone() }, [a?.status]) // eslint-disable-line react-hooks/exhaustive-deps
  if (error) return <Err msg={error} />
  if (!a) return <div className="card"><Skeleton /></div>
  const f = a.facts ?? {}
  const by: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  a.findings.forEach((x: any) => by[x.severity]++)
  const groups: string[] = [...new Set<string>(a.checks.map((c: any) => c.group))]
  return (
    <div className="card" id="audit">
      <div className="row between">
        <h2>Audit du serveur {a.server.name} <span className="muted small">· {a.server.host}:{a.server.port} · {fmt(a.createdAt)}</span></h2>
        <div className="row">{a.status === 'DONE' && <a className="btn sm" href={`/api/servers/audits/${a.id}/report`}><Icon name="file" />Rapport PDF</a>}<button className="btn ghost sm" onClick={onClose}>Fermer</button></div>
      </div>
      {running && <div className="note"><span className="spin" />Audit en cours : connexion SSH, relevé des services exposés, exécution des contrôles de lecture… (une à deux minutes)</div>}
      {a.status === 'FAILED' && <Err msg={`Audit en échec : ${a.error}`} />}
      {a.status === 'DONE' && (
        <>
          <div className="grid g5" style={{ marginBottom: 16 }}>
            <div className="stat"><b style={{ color: a.score >= 75 ? 'var(--ok)' : a.score >= 50 ? 'var(--med)' : 'var(--danger)' }}>{a.score}<span>/100</span></b><span>Score de configuration</span></div>
            <div className="stat"><b style={{ color: by.CRITICAL + by.HIGH ? 'var(--high)' : undefined }}>{by.CRITICAL + by.HIGH}</b><span>Critiques + élevés</span></div>
            <div className="stat"><b>{a.checks.filter((c: any) => c.status === 'PASS').length}<span>/{a.checks.filter((c: any) => c.status !== 'SKIP' && c.status !== 'INFO').length}</span></b><span>Contrôles conformes</span></div>
            <div className="stat"><b>{(f.openPorts ?? []).length}</b><span>Ports ouverts depuis Internet</span></div>
            <div className="stat"><b>{f.pendingUpdates ?? '—'}</b><span>Mises à jour en attente{f.securityUpdates ? <small className="muted"> · {f.securityUpdates} sécurité</small> : null}</span></div>
          </div>
          <dl className="kv">
            <dt>Système</dt><dd>{f.os ?? '—'} · noyau {f.kernel ?? '—'} · hôte {f.hostname ?? '—'}{f.uptimeDays != null && ` · ${f.uptimeDays} jour(s) depuis le dernier redémarrage`}</dd>
            <dt>Ressources</dt><dd>{f.cores ? `${f.cores} cœur(s)` : '—'}{f.memoryMb ? ` · ${f.memoryMb} Mo de mémoire (${f.memoryAvailableMb} Mo disponibles)` : ''}{f.diskUsedPct != null ? ` · disque racine ${f.diskUsedPct} %` : ''}{f.load1 != null ? ` · charge ${f.load1}` : ''}</dd>
            <dt>SSH</dt><dd>{f.ssh ? `PermitRootLogin ${f.ssh.permitRootLogin ?? 'défaut'} · PasswordAuthentication ${f.ssh.passwordAuthentication ?? 'défaut'} · port ${f.ssh.port ?? 22}` : 'configuration non lisible'} · {f.authorizedKeys ?? 0} clé(s) autorisée(s)</dd>
            <dt>Ports joignables depuis Internet</dt><dd>{(f.openPorts ?? []).length ? f.openPorts.join(', ') : <span className="badge ok">aucun des 16 ports testés</span>}</dd>
            {f.listening?.length > 0 && <><dt>Services en écoute</dt><dd className="mono small">{f.listening.map((l: any) => `${l.addr}:${l.port}${l.proc ? ` (${l.proc})` : ''}`).join('  ·  ')}</dd></>}
          </dl>
          <Tabs value={tab} onChange={setTab} tabs={[{ id: 'findings', label: <>Constats <span className="badge">{a.findings.length}</span></> }, { id: 'checks', label: <>Contrôles <span className="badge">{a.checks.length}</span></> }, { id: 'exposure', label: 'Exposition réseau' }, { id: 'logs', label: <>Journaux et mesures{f.logs?.measures?.length ? <span className="badge">{f.logs.measures.length}</span> : null}</> }]} />
          {tab === 'findings' && (a.findings.length === 0 ? <Empty icon="shield">Aucun constat : configuration conforme aux contrôles exécutés.</Empty> : a.findings.map((x: any, i: number) => (
            <div key={i} className={`finding ${x.severity}`}>
              <div className="row between"><div className="row"><Sev s={x.severity} /><b>{x.title}</b><span className="badge">{CAT_FR[x.category] ?? x.category}</span>{x.cwe && <span className="muted small">{x.cwe}</span>}</div><PlainToggle f={x} /></div>
              <dl><dt>{t('Description')}</dt><dd>{x.description}</dd><dt>{t('Preuve')}</dt><dd className="mono">{x.evidence}</dd><dt>{t('Recommandation')}</dt><dd>{x.recommendation}</dd></dl>
            </div>
          )))}
          {tab === 'checks' && groups.map((g) => (
            <div key={g} style={{ marginBottom: 14 }}>
              <h3>{g}</h3>
              <div className="tablewrap"><table><tbody>{a.checks.filter((c: any) => c.group === g).map((c: any, i: number) => <tr key={i}><td style={{ width: 130 }}><span className={`badge ${STATUS[c.status].cls}`}>{STATUS[c.status].label}</span></td><td>{c.name}</td><td className="muted small mono">{c.detail}</td></tr>)}</tbody></table></div>
            </div>
          ))}
          {tab === 'logs' && <LogsPanel logs={f.logs ?? {}} />}
          {tab === 'exposure' && (
            <div className="tablewrap"><table>
              <thead><tr><th>Port</th><th>Service</th><th>Depuis Internet</th><th>Risque</th></tr></thead>
              <tbody>{(f.exposure ?? []).map((e: any) => <tr key={e.port}><td className="mono">{e.port}</td><td>{e.name}</td><td>{e.open ? <span className="badge bad">joignable</span> : <span className="badge ok">fermé / filtré</span>}</td><td className="small">{e.risky ? (e.open ? 'À restreindre : service d\'administration ou de données' : 'Service sensible, correctement filtré') : e.open ? 'Service public attendu' : '—'}</td></tr>)}</tbody>
            </table></div>
          )}
          <p className="muted small" style={{ marginTop: 10 }}>Contrôles de lecture seule exécutés avec le compte {a.server.username}. Les contrôles « non évalués » nécessitent sudo sans mot de passe. <CopyBtn text={`Serveur ${a.server.name} (${a.server.host}) — score ${a.score}/100 — ${SEVS.map((s) => `${by[s]} ${SEV_FR[s].toLowerCase()}`).join(', ')}`} label="Copier le résumé" /></p>
        </>
      )}
    </div>
  )
}

const PRIO_CLS: Record<string, string> = { P1: 'bad', P2: 'warn', P3: '' }
const PRIO_FR: Record<string, string> = { P1: 'Immédiat', P2: 'Court terme', P3: 'À planifier' }
const TopList = ({ items, suffix = '' }: { items?: Array<{ key: string; n: number }>; suffix?: string }) => (!items?.length ? <span className="muted">—</span> : <span className="mono small">{items.map((x) => `${x.key} (${x.n}${suffix})`).join('  ·  ')}</span>)
function LogsPanel({ logs }: { logs: any }) {
  const s = logs.ssh, w = logs.web
  if (!logs.sources?.length && !logs.kernel) return <Empty icon="file">Aucun journal lisible avec ce compte : donnez-lui l'accès en lecture à /var/log/auth.log et aux journaux du serveur web (groupe adm), ou sudo sans mot de passe.</Empty>
  return (
    <>
      {logs.measures?.length > 0 ? (
        <div className="card" style={{ background: 'var(--panel2)' }}>
          <div className="row between"><h2>Mesures de sécurité recommandées</h2><CopyBtn text={logs.measures.map((m: any, i: number) => `${i + 1}. [${m.priority}] ${m.text}`).join('\n')} label="Copier les mesures" /></div>
          <p className="muted small">Déduites des vecteurs d'attaque observés dans les journaux. À transmettre à l'équipe d'exploitation ; les mesures P1 sont à appliquer sans attendre.</p>
          <ol className="measures">{logs.measures.map((m: any, i: number) => <li key={i}><span className={`badge ${PRIO_CLS[m.priority]}`}>{m.priority} · {PRIO_FR[m.priority]}</span><span>{m.text}</span></li>)}</ol>
        </div>
      ) : <div className="note ok"><Icon name="check" /><span>Aucun vecteur d'attaque notable dans les journaux analysés : aucune mesure supplémentaire déduite.</span></div>}
      <p className="muted small">Sources analysées : {logs.sources?.join(' · ') || 'aucune'}{s?.window && ` · fenêtre SSH : ${s.window}`}</p>
      {s && (
        <div className="card">
          <h2>Authentification SSH</h2>
          <div className="grid g5" style={{ marginBottom: 12 }}>
            <div className="stat"><b style={{ color: s.failed + s.invalid >= 200 ? 'var(--high)' : undefined }}>{s.failed + s.invalid}</b><span>Échecs d'authentification</span></div>
            <div className="stat"><b>{s.attackers}</b><span>Adresses à l'origine des échecs</span></div>
            <div className="stat"><b>{s.invalid}</b><span>Comptes inexistants testés</span></div>
            <div className="stat"><b>{s.accepted}</b><span>Connexions acceptées{s.acceptedPassword ? <small className="muted"> · {s.acceptedPassword} par mot de passe</small> : null}</span></div>
            <div className="stat"><b>{s.preauth}</b><span>Connexions sans authentification (balayage)</span></div>
          </div>
          <dl className="kv">
            <dt>Principales sources d'échecs</dt><dd><TopList items={s.topAttackers} /></dd>
            <dt>Comptes inexistants les plus testés</dt><dd><TopList items={s.topInvalidUsers} /></dd>
            <dt>Connexions acceptées par adresse</dt><dd><TopList items={s.acceptedByIp} /></dd>
            <dt>Comptes connectés</dt><dd><TopList items={s.acceptedUsers} /></dd>
            {s.sudoUsers?.length > 0 && <><dt>Utilisation de sudo</dt><dd><TopList items={s.sudoUsers} /></dd></>}
          </dl>
        </div>
      )}
      {w && (
        <div className="card">
          <h2>Accès web</h2>
          <div className="grid g5" style={{ marginBottom: 12 }}>
            <div className="stat"><b>{w.requests}</b><span>Requêtes analysées<small className="muted"> · {w.uniqueIps} adresses</small></span></div>
            <div className="stat"><b style={{ color: w.payloads ? 'var(--high)' : 'var(--ok)' }}>{w.payloads}</b><span>Charges d'attaque (SQLi, XSS, traversée…)</span></div>
            <div className="stat"><b style={{ color: w.scans >= 20 ? 'var(--med)' : undefined }}>{w.scans}</b><span>Balayages de chemins sensibles</span></div>
            <div className="stat"><b style={{ color: w.loginPosts >= 100 ? 'var(--high)' : undefined }}>{w.loginPosts}</b><span>Tentatives de connexion web</span></div>
            <div className="stat"><b>{w.status.s4}<span> · {w.status.s5}</span></b><span>Réponses 4xx · 5xx</span></div>
          </div>
          <dl className="kv">
            <dt>Types de charges détectées</dt><dd><TopList items={w.payloadKinds} /></dd>
            <dt>Sources des charges</dt><dd><TopList items={w.topPayloadIps} /></dd>
            <dt>Chemins sensibles balayés</dt><dd><TopList items={w.topScanPaths} /></dd>
            <dt>Sources des balayages</dt><dd><TopList items={w.topScanIps} /></dd>
            <dt>Outils identifiés (agent utilisateur)</dt><dd><TopList items={w.tools} /></dd>
            <dt>Sources des tentatives de connexion</dt><dd><TopList items={w.topLoginIps} /></dd>
            <dt>Adresses les plus actives</dt><dd><TopList items={w.topIps} /></dd>
          </dl>
        </div>
      )}
      {(logs.bans != null || logs.kernel?.length > 0) && (
        <div className="card">
          <h2>Bannissements et noyau</h2>
          <dl className="kv">
            {logs.bans != null && <><dt>Bannissements fail2ban</dt><dd>{logs.bans}</dd></>}
            {logs.kernel?.length > 0 && <><dt>Événements noyau</dt><dd className="mono small">{logs.kernel.join('\n')}</dd></>}
          </dl>
        </div>
      )}
    </>
  )
}

function PlainToggle({ f }: { f: any }) {
  const [on, setOn] = useState(() => { try { return localStorage.getItem('sx-plain') === '1' } catch { return false } })
  return (
    <>
      <button className={'btn ghost sm' + (on ? ' active' : '')} onClick={() => setOn(!on)}>{t('En clair')}</button>
      {on && <div style={{ flexBasis: '100%' }}><PlainBox f={f} /></div>}
    </>
  )
}
