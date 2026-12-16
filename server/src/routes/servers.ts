// Serveurs : déclaration, identifiants chiffrés, déclaration de responsabilité, test de connexion, audits de configuration.
import { prisma, HttpError, secured, str, audit, withLock } from '../core.js'
import { config } from '../config.js'
import { encrypt } from '../security.js'
import { resolveHost, runServerAudit, testServer, parseAudit } from '../servers.js'
import { buildServerPdf } from '../report.js'

const PUBLIC = { id: true, orgId: true, projectId: true, name: true, host: true, port: true, username: true, authType: true, description: true, authorized: true, authorizedAt: true, authorizedBy: true, authorizationExpires: true, lastStatus: true, lastScore: true, lastCheckedAt: true, createdAt: true }

export default async function serverRoutes(app: any) {
  app.get('/servers', secured('project.read', async () => {
    const list = await prisma.server.findMany({ orderBy: { createdAt: 'desc' }, select: { ...PUBLIC, project: { select: { id: true, name: true } }, audits: { orderBy: { createdAt: 'desc' }, take: 1, select: { id: true, status: true, score: true, createdAt: true, error: true } }, _count: { select: { audits: true } } } })
    return list.map((s) => ({ ...s, lastAudit: s.audits[0] ?? null, audits: undefined, auditCount: s._count.audits, _count: undefined }))
  }))

  const readBody = (b: any, partial = false) => {
    const data: any = {}
    if (!partial || b.name !== undefined) { data.name = str(b.name, 80); if (!data.name) throw new HttpError(400, 'Nom du serveur requis') }
    if (!partial || b.host !== undefined) { data.host = str(b.host, 253).toLowerCase().replace(/^[a-z]+:\/\//, '').split('/')[0]; if (!data.host) throw new HttpError(400, "Adresse du serveur requise (nom d'hôte ou IP)") }
    if (!partial || b.port !== undefined) { data.port = Math.max(1, Math.min(65535, Number(b.port) || 22)) }
    if (!partial || b.username !== undefined) { data.username = str(b.username, 64) || 'root'; if (!/^[a-z_][a-z0-9_.-]{0,31}$/i.test(data.username)) throw new HttpError(400, "Nom d'utilisateur invalide") }
    if (!partial || b.authType !== undefined) { data.authType = b.authType === 'PASSWORD' ? 'PASSWORD' : 'KEY' }
    if (b.description !== undefined) data.description = str(b.description, 500)
    const cred = String(b.credential ?? '')
    if (cred) {
      if (cred.length > 20000) throw new HttpError(400, 'Identifiant trop long')
      if ((data.authType ?? b.authType) === 'KEY' && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(cred)) throw new HttpError(400, 'La clé privée doit être au format PEM/OpenSSH (-----BEGIN … PRIVATE KEY-----)')
      data.credential = encrypt(cred)
    } else if (!partial) throw new HttpError(400, data.authType === 'PASSWORD' ? 'Mot de passe requis' : 'Clé privée requise')
    if (b.passphrase !== undefined) data.passphrase = b.passphrase ? encrypt(String(b.passphrase).slice(0, 500)) : ''
    return data
  }

  app.post('/servers', secured('application.manage', async (ctx, req) => {
    const b = req.body ?? {}
    const data = readBody(b)
    try { await resolveHost(data.host) } catch (e: any) { throw new HttpError(400, e.message) }
    return withLock(ctx.orgId, async () => {
      const project = await prisma.project.findFirst({ where: { id: str(b.projectId) } })
      if (!project) throw new HttpError(404, 'Projet introuvable')
      if (config.enforceQuotas && (await prisma.server.count()) >= ctx.plan.apps) throw new HttpError(402, `${ctx.plan.apps} serveur(s) maximum avec la formule ${ctx.plan.label} (même quota que les applications)`)
      const s = await prisma.server.create({ data: { ...data, projectId: project.id, orgId: ctx.orgId }, select: PUBLIC })
      await audit(req, ctx, 'server.create', `${s.name} (${s.host}:${s.port}, ${s.username}, ${s.authType})`)
      return s
    })
  }))

  app.patch('/servers/:id', secured('application.manage', async (ctx, req) => {
    const b = req.body ?? {}
    const data = readBody(b, true)
    if (data.host) { try { await resolveHost(data.host) } catch (e: any) { throw new HttpError(400, e.message) } }
    const r = await prisma.server.updateMany({ where: { id: req.params.id }, data })
    if (!r.count) throw new HttpError(404, 'Serveur introuvable')
    await audit(req, ctx, 'server.update', `${req.params.id} → ${Object.keys(data).filter((k) => k !== 'credential' && k !== 'passphrase').join(', ')}${data.credential ? ' + identifiant' : ''}`)
    return { ok: true }
  }))

  app.delete('/servers/:id', secured('application.delete', async (ctx, req) => {
    const r = await prisma.server.deleteMany({ where: { id: req.params.id } })
    if (!r.count) throw new HttpError(404, 'Serveur introuvable')
    await audit(req, ctx, 'server.delete', req.params.id)
    return { ok: true }
  }))

  // Déclaration de responsabilité : le serveur appartient à l'organisation ou une autorisation écrite existe
  app.post('/servers/:id/authorize', secured('application.authorize', async (ctx, req) => {
    const b = req.body ?? {}
    if (b.declaration !== true) throw new HttpError(400, 'Vous devez déclarer être responsable de ce serveur ou détenir une autorisation écrite')
    const s = await prisma.server.findFirst({ where: { id: req.params.id } })
    if (!s) throw new HttpError(404, 'Serveur introuvable')
    const months = Math.max(1, Math.min(24, Number(b.months) || 12))
    await prisma.server.update({ where: { id: s.id }, data: { authorized: true, authorizedAt: new Date(), authorizedBy: ctx.user.id, authorizationExpires: new Date(Date.now() + months * 30 * 86400_000) } })
    await audit(req, ctx, 'server.authorize', `Déclaration de responsabilité par ${ctx.user.email} pour ${s.name} (${s.host}) — ${months} mois`)
    return { ok: true }
  }))
  app.post('/servers/:id/revoke-authorization', secured('application.authorize', async (ctx, req) => {
    const r = await prisma.server.updateMany({ where: { id: req.params.id }, data: { authorized: false } })
    if (!r.count) throw new HttpError(404, 'Serveur introuvable')
    await audit(req, ctx, 'server.authorization_revoked', req.params.id)
    return { ok: true }
  }))

  app.post('/servers/:id/test', secured('application.manage', async (ctx, req) => {
    const s = await prisma.server.findFirst({ where: { id: req.params.id } })
    if (!s) throw new HttpError(404, 'Serveur introuvable')
    try {
      const r = await testServer(s)
      await prisma.server.update({ where: { id: s.id }, data: { lastStatus: 'OK', lastCheckedAt: new Date() } })
      await audit(req, ctx, 'server.test', `${s.name} — ${r.detail}`)
      return r
    } catch (e: any) {
      await prisma.server.update({ where: { id: s.id }, data: { lastStatus: 'ERROR', lastCheckedAt: new Date() } })
      return { ok: false, detail: String(e?.message ?? e).slice(0, 300) }
    }
  }))

  app.post('/servers/:id/audit', secured('scan.run', async (ctx, req) => {
    const s = await prisma.server.findFirst({ where: { id: req.params.id } })
    if (!s) throw new HttpError(404, 'Serveur introuvable')
    if (!s.authorized) throw new HttpError(403, 'Déclarez votre responsabilité sur ce serveur avant de lancer un audit')
    if (s.authorizationExpires && s.authorizationExpires < new Date()) throw new HttpError(403, 'La déclaration de responsabilité a expiré : renouvelez-la')
    if (await prisma.serverAudit.findFirst({ where: { serverId: s.id, status: 'RUNNING', createdAt: { gt: new Date(Date.now() - 5 * 60_000) } } })) throw new HttpError(429, 'Un audit de ce serveur est déjà en cours')
    const a = await prisma.serverAudit.create({ data: { orgId: ctx.orgId, serverId: s.id, createdById: ctx.user.id } })
    await audit(req, ctx, 'server.audit', `${s.name} (${s.host})`)
    setImmediate(() => runServerAudit(a.id).catch((e) => console.error('[server audit]', e)))
    return { id: a.id }
  }))

  app.get('/servers/:id/audits', secured('scan.read', async (ctx, req) => {
    const list = await prisma.serverAudit.findMany({ where: { serverId: req.params.id }, orderBy: { createdAt: 'desc' }, take: 20, select: { id: true, status: true, score: true, createdAt: true, finishedAt: true, error: true } })
    return list
  }))
  app.get('/servers/audits/:id/report', secured('report.download', async (ctx, req, reply) => {
    const a = await prisma.serverAudit.findFirst({ where: { id: req.params.id }, include: { server: { select: { id: true, name: true, host: true, port: true, username: true } } } })
    if (!a || a.status !== 'DONE') throw new HttpError(404, 'Audit terminé introuvable')
    await audit(req, ctx, 'report.server', `${a.server.name} (${a.id})`)
    const pdf = await buildServerPdf(parseAudit(a), ctx.org.name)
    return reply.header('content-type', 'application/pdf').header('content-disposition', `${req.query?.inline ? 'inline' : 'attachment'}; filename="sentinelx-serveur-${a.id}.pdf"`).send(pdf)
  }))
  app.get('/servers/audits/:id', secured('scan.read', async (ctx, req) => {
    const a = await prisma.serverAudit.findFirst({ where: { id: req.params.id }, include: { server: { select: { id: true, name: true, host: true, port: true, username: true } } } })
    if (!a) throw new HttpError(404, 'Audit introuvable')
    return parseAudit(a)
  }))
}
