import React, { useState } from 'react'
import { Link } from 'react-router-dom'
import { CONTACT } from './Footer'
import { GLOSSARY, t, useLang } from './i18n'
import { Icon, PageHead, Tabs } from './ui'

/** Centre d'aide : prise en main, lecture des résultats, glossaire, questions fréquentes. */
export function Help() {
  const { lang } = useLang()
  const [tab, setTab] = useState('start')
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const fr = lang === 'fr'
  const SECTIONS: Array<{ id: string; title: string; items: Array<{ h: string; p: React.ReactNode }> }> = [
    { id: 'start', title: t('Bien démarrer'), items: [
      { h: fr ? '1. Créer un projet' : '1. Create a project', p: fr ? <>Dans <Link to="/app/projects">Projets et applications</Link>, un projet regroupe les sites, API et serveurs d'un même produit ou client. Indiquez un nom, une description et, si vous le souhaitez, un responsable technique.</> : <>In <Link to="/app/projects">Projects & applications</Link>, a project groups the sites, APIs and servers of one product or customer. Enter a name, a description and, optionally, a technical lead.</> },
      { h: fr ? '2. Ajouter une application' : '2. Add an application', p: fr ? 'Cliquez sur « Ajouter une application » : nom, adresse complète (https://…), type (site web ou API) et environnement (production, staging, développement). Vous devez être propriétaire de l\'adresse ou disposer d\'une autorisation écrite.' : 'Click "Add an application": name, full address (https://…), type (website or API) and environment (production, staging, development). You must own the address or hold written authorization.' },
      { h: fr ? '3. Déclarer l\'autorisation d\'audit' : '3. Declare the audit authorization', p: fr ? 'Aucun audit ne démarre sans cette étape. Sur la ligne de l\'application, ouvrez « Déclarer l\'autorisation », choisissez le périmètre (passif, actif non destructif, test de charge), puis signez la déclaration. Elle est journalisée avec votre nom et la date.' : 'No audit starts without this step. On the application row, open "Declare authorization", choose the scope (passive, non-destructive active, load test), then sign the declaration. It is logged with your name and the date.' },
      { h: fr ? '4. Lancer un audit' : '4. Run an audit', p: fr ? <>Cliquez sur « Auditer » ou allez dans <Link to="/app/scans">Campagnes d'audit</Link>. Le profil standard suffit pour commencer ; le profil approfondi analyse plus de pages. Suivez la progression en direct, puis ouvrez le détail.</> : <>Click "Audit" or go to <Link to="/app/scans">Audit campaigns</Link>. The standard profile is enough to start; the deep profile analyzes more pages. Follow the progress live, then open the details.</> },
      { h: fr ? '5. Corriger et suivre' : '5. Fix and track', p: fr ? <>Dans <Link to="/app/findings">Vulnérabilités</Link>, chaque constat se qualifie (confirmée, assignée, corrigée…), s'assigne à un membre et se commente. Le « Plan de correction » ordonne tout ce qu'il y a à faire. Relancez un audit pour vérifier : les constats corrigés disparaissent, les régressions sont signalées.</> : <>In <Link to="/app/findings">Vulnerabilities</Link>, each finding can be qualified (confirmed, assigned, fixed…), assigned to a member and commented. The "Remediation plan" orders everything to do. Run a new audit to verify: fixed findings disappear, regressions are flagged.</> },
      { h: fr ? '6. Surveiller et partager' : '6. Monitor and share', p: fr ? <>Activez le <Link to="/app/monitoring">monitoring</Link> pour être alerté en cas de panne ou de disparition d'une protection. Téléchargez les <Link to="/app/reports">rapports</Link> (PDF, JSON, CSV, SARIF) ou créez un lien de partage temporaire.</> : <>Enable <Link to="/app/monitoring">monitoring</Link> to be alerted on outages or when a protection disappears. Download <Link to="/app/reports">reports</Link> (PDF, JSON, CSV, SARIF) or create a temporary share link.</> },
    ] },
    { id: 'read', title: t('Comprendre un audit'), items: [
      { h: fr ? 'Le score' : 'The score', p: fr ? 'Chaque module (QA, sécurité, API, performance) donne une note sur 100 ; le score global est leur moyenne. Le score de sécurité ne dépend que des constats ; la performance mesure le temps de réponse réel du site, qui varie selon sa charge du moment.' : 'Each module (QA, security, API, performance) gives a mark out of 100; the global score is their average. The security score depends only on findings; performance measures the site\'s real response time, which varies with its load at that moment.' },
      { h: fr ? 'Les gravités' : 'Severities', p: fr ? 'Critique : à traiter aujourd\'hui. Élevée : cette semaine. Moyenne : dans le mois. Faible : bonne pratique à prévoir. Information : utile à connaître, rien d\'urgent.' : 'Critical: handle today. High: this week. Medium: within the month. Low: good practice to schedule. Info: useful to know, nothing urgent.' },
      { h: fr ? 'Les statuts' : 'Statuses', p: fr ? 'Détectée (nouvelle) → Confirmée (vérifiée par vous) → Assignée → En cours → Corrigée → Retestée (vérifiée par un nouvel audit) → Clôturée. « Faux positif » écarte un constat non pertinent, avec une justification.' : 'Detected (new) → Confirmed (verified by you) → Assigned → In progress → Fixed → Retested (verified by a new audit) → Closed. "False positive" dismisses an irrelevant finding, with a justification.' },
      { h: fr ? 'Preuve, recommandation, références' : 'Evidence, recommendation, references', p: fr ? 'La preuve montre ce que l\'audit a observé (en-tête, réponse, extrait). La recommandation explique la correction ; un exemple de configuration est copiable quand il s\'agit d\'un réglage serveur. Les références CWE et OWASP renvoient aux fiches publiques.' : 'Evidence shows what the audit observed (header, response, excerpt). The recommendation explains the fix; a configuration example is copyable when it is a server setting. CWE and OWASP references link to public entries.' },
      { h: fr ? 'Pourquoi deux audits du même site donnent des scores différents ?' : 'Why do two audits of the same site give different scores?', p: fr ? 'Le site lui-même change d\'état : temps de réponse, ressources lentes, pages qui n\'ont pas répondu à temps. La synthèse signale les contrôles non concluants ; relancez l\'audit pour une couverture complète. Le score de sécurité, lui, est stable tant que la configuration ne change pas.' : 'The site itself changes state: response time, slow resources, pages that did not answer in time. The summary reports inconclusive checks; run the audit again for full coverage. The security score stays stable as long as the configuration does not change.' },
      { h: fr ? 'Rapport de sécurité par projet' : 'Per-project security report', p: fr ? 'Dans un projet, « Rapport de sécurité » recense les vecteurs d\'attaque, l\'état de l\'authentification et du chiffrement, et classe toutes les possibilités d\'attaque par priorité (P1 à P4) pour toutes les applications du projet.' : 'In a project, "Security report" lists attack vectors, the state of authentication and encryption, and ranks every attack possibility by priority (P1 to P4) across all the project\'s applications.' },
    ] },
    { id: 'plain', title: t('Lire les résultats sans être développeur'), items: [
      { h: fr ? 'Le mode « En clair »' : 'The "In plain words" mode', p: fr ? 'Sur chaque constat, le bouton « En clair » (ou l\'interrupteur « Mode simple » en haut de la liste) affiche trois phrases sans jargon : ce que cela veut dire, ce qui pourrait arriver, ce qu\'il faut faire, avec le niveau d\'urgence. Vous pouvez transmettre ce texte tel quel à votre hébergeur ou prestataire.' : 'On each finding, the "In plain words" button (or the "Plain mode" switch at the top of the list) shows three jargon-free sentences: what it means, what could happen, what to do, with the urgency level. You can forward this text as is to your host or provider.' },
      { h: fr ? 'À qui transmettre quoi ?' : 'Whom to forward what?', p: fr ? 'En-têtes, HTTPS, certificat, versions divulguées : à l\'hébergeur ou à l\'administrateur du serveur. Injection, CSRF, authentification, cookies, API : au développeur de l\'application. DNS et e-mail : au gestionnaire du nom de domaine. Serveurs : à l\'équipe d\'exploitation, avec les mesures P1 en priorité.' : 'Headers, HTTPS, certificate, disclosed versions: to the host or server administrator. Injection, CSRF, authentication, cookies, API: to the application developer. DNS and email: to the domain administrator. Servers: to the operations team, P1 measures first.' },
      { h: fr ? 'Par où commencer ?' : 'Where to start?', p: fr ? 'Ouvrez « Plan de correction » dans Vulnérabilités : les constats y sont déjà classés par gravité avec un effort estimé. Traitez les critiques et élevés, puis regroupez les constats de même nature (par exemple tous les en-têtes en une seule intervention).' : 'Open "Remediation plan" in Vulnerabilities: findings are already ranked by severity with an estimated effort. Handle critical and high first, then group findings of the same kind (for instance all headers in one intervention).' },
    ] },
    { id: 'servers', title: t('Serveurs'), items: [
      { h: fr ? 'Déclarer un serveur' : 'Declare a server', p: fr ? 'Adresse, port SSH, utilisateur et clé privée (recommandé) ou mot de passe. Créez une clé dédiée : ssh-keygen -t ed25519 -f sentinelx_audit, ajoutez la clé publique au compte d\'audit sur le serveur, collez la clé privée dans le formulaire. Elle est chiffrée et jamais réaffichée.' : 'Address, SSH port, user and private key (recommended) or password. Create a dedicated key: ssh-keygen -t ed25519 -f sentinelx_audit, add the public key to the audit account on the server, paste the private key in the form. It is encrypted and never shown again.' },
      { h: fr ? 'Ce que fait l\'audit' : 'What the audit does', p: fr ? 'Lecture seule : système et mises à jour, service SSH et clés, pare-feu, services en écoute, comptes, durcissement, ressources, conteneurs, puis analyse des journaux récents (authentification, accès web, bannissements, noyau) pour en déduire les vecteurs d\'attaque observés et des mesures classées P1, P2, P3. Un compte avec sudo sans mot de passe permet d\'évaluer tous les contrôles.' : 'Read-only: system and updates, SSH service and keys, firewall, listening services, accounts, hardening, resources, containers, then analysis of recent logs (authentication, web access, bans, kernel) to derive the observed attack vectors and measures ranked P1, P2, P3. An account with passwordless sudo lets all checks run.' },
    ] },
    { id: 'faq', title: t('Questions fréquentes'), items: [
      { h: fr ? 'Puis-je auditer n\'importe quel site ?' : 'Can I audit any website?', p: fr ? 'Non. Vous devez être propriétaire de la cible ou détenir une autorisation écrite, et le déclarer. La déclaration est journalisée.' : 'No. You must own the target or hold written authorization, and declare it. The declaration is logged.' },
      { h: fr ? 'Les contrôles peuvent-ils abîmer mon site ?' : 'Can the checks damage my site?', p: fr ? 'Les contrôles par défaut sont passifs (lecture seule). Les contrôles actifs sont non destructifs et exigent une autorisation spécifique. Les tests de charge sont plafonnés et s\'arrêtent si le site se dégrade.' : 'Default checks are passive (read-only). Active checks are non-destructive and require specific authorization. Load tests are capped and stop if the site degrades.' },
      { h: fr ? 'Pourquoi mon e-mail est-il « non confirmé » ?' : 'Why is my email "not confirmed"?', p: fr ? 'En mode démonstration, sans serveur d\'envoi, le lien de confirmation est affiché dans l\'interface (« Renvoyer le lien »). Cliquez dessus pour confirmer.' : 'In demo mode, without a mail server, the confirmation link is displayed in the interface ("Resend link"). Click it to confirm.' },
      { h: fr ? 'Que signifie « contrôles actifs non inclus dans la formule » ?' : 'What does "active checks not included in the plan" mean?', p: fr ? 'La formule Starter n\'inclut que les contrôles passifs. Les formules Professional et Business ajoutent les contrôles actifs, le module API et davantage de navigateurs.' : 'The Starter plan includes passive checks only. Professional and Business add active checks, the API module and more browsers.' },
      { h: fr ? 'Comment changer de langue ou de thème ?' : 'How do I change language or theme?', p: fr ? 'Dans la barre haute (icône globe et icône soleil/lune) ou dans Paramètres › Profil.' : 'In the top bar (globe icon and sun/moon icon) or in Settings › Profile.' },
      { h: fr ? 'Qui peut faire quoi ?' : 'Who can do what?', p: fr ? 'Administrateur : tout. Responsable technique : projets, applications, autorisations, audits, assignations. Auditeur / analyste : audits et qualification des constats. Lecteur : consultation seule.' : 'Administrator: everything. Technical lead: projects, applications, authorizations, audits, assignments. Auditor / analyst: audits and finding qualification. Reader: view only.' },
    ] },
  ]
  const match = (s: string) => !needle || s.toLowerCase().includes(needle)
  return (
    <>
      <PageHead title={t('Aide')} sub={t('Guide d\'utilisation') + (fr ? ' : prise en main pas à pas, lecture des résultats, serveurs, glossaire et questions fréquentes.' : ': step-by-step onboarding, reading results, servers, glossary and FAQ.')}>
        <input placeholder={fr ? 'Rechercher dans l\'aide' : 'Search help'} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t('Rechercher')} />
      </PageHead>
      {!needle && <Tabs value={tab} onChange={setTab} tabs={[...SECTIONS.map((s) => ({ id: s.id, label: s.title })), { id: 'glossary', label: t('Glossaire') }]} />}
      {(needle ? SECTIONS : SECTIONS.filter((s) => s.id === tab)).map((s) => {
        const items = s.items.filter((it) => match(it.h) || match(typeof it.p === 'string' ? it.p : ''))
        if (!items.length) return null
        return (
          <div className="card" key={s.id}>
            <h2>{s.title}</h2>
            <div className="helplist">{items.map((it) => <details key={it.h} className="faq-item" open={!needle && s.id === 'start'}><summary>{it.h}<Icon name="plus" /></summary><p>{it.p}</p></details>)}</div>
          </div>
        )
      })}
      {(needle || tab === 'glossary') && (
        <div className="card">
          <h2>{t('Glossaire')}</h2>
          <dl className="kv glossary">{GLOSSARY.filter((g) => match(g.term) || match(fr ? g.fr : g.en)).map((g) => <React.Fragment key={g.term}><dt>{g.term}</dt><dd>{fr ? g.fr : g.en}</dd></React.Fragment>)}</dl>
        </div>
      )}
      <div className="card">
        <h2>{t('Besoin d\'aide ?')}</h2>
        <p className="muted">{fr ? 'Écrivez-nous : ' : 'Write to us: '}<a href={`mailto:${CONTACT.email}`}>{CONTACT.email}</a>{CONTACT.phones[0] && <> · {CONTACT.phones[0]}</>} · {CONTACT.city}</p>
      </div>
    </>
  )
}
