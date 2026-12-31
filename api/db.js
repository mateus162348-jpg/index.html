import { getSession, json, sameOrigin, sql } from './_lib/core.js'

const LISTABLE = ['config', 'usuarios', 'avisos', 'membros', 'ap', 'dm', 'gab']
const ADMIN_WRITE = ['config', 'usuarios', 'avisos', 'membros', 'cofre']
const SEG = /^[A-Za-z0-9_-]{1,100}$/
const MAX_BODY = 2 * 1024 * 1024

function parsePath(p) {
  if (typeof p !== 'string') return null
  const segs = p.split('/')
  if (segs.length < 2 || segs.length > 4 || !segs.every((s) => SEG.test(s))) return null
  const top = segs[0]
  if (top === 'data') {
    if (segs.length !== 4 || segs[1] !== 'users') return null
  } else if (segs.length !== 2 || ![...LISTABLE, 'cofre'].includes(top)) {
    return null
  }
  return { path: p, top, col: segs.slice(0, -1).join('/'), segs }
}

function canRead(doc, user) {
  if (doc.top === 'cofre') return user.role === 'admin'
  if (doc.top === 'data') return doc.segs[2] === user.id
  return true
}

function canWrite(doc, user) {
  if (ADMIN_WRITE.includes(doc.top)) return user.role === 'admin'
  if (doc.top === 'ap') return doc.segs[1] === user.id || user.role === 'admin'
  if (doc.top === 'dm' || doc.top === 'gab') return doc.segs[1] === user.id
  if (doc.top === 'data') return doc.segs[2] === user.id
  return false
}

function sanitize(col, data) {
  if (col !== 'usuarios' || !data) return data
  const { salt, hash, ...rest } = data
  return rest
}

export async function GET(request) {
  try {
    const user = await getSession(request)
    if (!user) return json({ error: 'Não autenticado' }, { status: 401 })
    const url = new URL(request.url)

    const one = url.searchParams.get('doc')
    if (one !== null) {
      const doc = parsePath(one)
      if (!doc) return json({ error: 'Caminho inválido' }, { status: 400 })
      if (!canRead(doc, user)) return json({ error: 'Sem permissão' }, { status: 403 })
      const [row] = await sql`SELECT data FROM app_docs WHERE path = ${doc.path}`
      return json({ exists: !!row, data: row ? sanitize(doc.top, row.data) : null })
    }

    const cols = (url.searchParams.get('cols') || '').split(',').filter((c) => LISTABLE.includes(c))
    const vers = (url.searchParams.get('vers') || '').split(',')
    const asked = (url.searchParams.get('cols') || '').split(',')
    const known = {}
    asked.forEach((c, i) => {
      known[c] = vers[i] ? decodeURIComponent(vers[i]) : ''
    })
    if (!cols.length) return json({ cols: {} })

    const stamps = await sql`
      SELECT col, count(*)::int AS n, coalesce(max(updated_at), 'epoch')::text AS m
      FROM app_docs WHERE col = ANY(${cols}) GROUP BY col`
    const version = {}
    cols.forEach((c) => {
      version[c] = '0|epoch'
    })
    stamps.forEach((s) => {
      version[s.col] = `${s.n}|${s.m}`
    })

    const changed = cols.filter((c) => known[c] !== version[c])
    const out = {}
    cols.forEach((c) => {
      out[c] = { v: version[c] }
    })
    if (changed.length) {
      const rows = await sql`SELECT path, col, data FROM app_docs WHERE col = ANY(${changed}) ORDER BY path`
      changed.forEach((c) => {
        out[c].docs = []
      })
      rows.forEach((r) => {
        out[r.col].docs.push({ id: r.path.slice(r.col.length + 1), data: sanitize(r.col, r.data) })
      })
    }
    return json({ cols: out })
  } catch (e) {
    console.error('db read error', e)
    return json({ error: 'Falha no servidor' }, { status: 500 })
  }
}

async function writeCheck(request) {
  if (!sameOrigin(request)) return { error: json({ error: 'Origem não permitida' }, { status: 403 }) }
  const user = await getSession(request)
  if (!user) return { error: json({ error: 'Não autenticado' }, { status: 401 }) }
  const doc = parsePath(new URL(request.url).searchParams.get('doc'))
  if (!doc) return { error: json({ error: 'Caminho inválido' }, { status: 400 }) }
  if (!canWrite(doc, user)) return { error: json({ error: 'Sem permissão' }, { status: 403 }) }
  return { user, doc }
}

export async function PUT(request) {
  try {
    const { error, user, doc } = await writeCheck(request)
    if (error) return error
    const text = await request.text()
    if (text.length > MAX_BODY) return json({ error: 'Conteúdo grande demais' }, { status: 413 })
    let data
    try {
      data = JSON.parse(text)
    } catch {
      return json({ error: 'JSON inválido' }, { status: 400 })
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return json({ error: 'Documento inválido' }, { status: 400 })
    }

    if (doc.top === 'usuarios') {
      if (typeof data.u !== 'string' || !data.u.trim()) return json({ error: 'Usuário inválido' }, { status: 400 })
      data.role = data.role === 'admin' ? 'admin' : 'user'
      if (doc.segs[1] === user.id && data.role !== 'admin') {
        return json({ error: 'Você não pode remover seu próprio acesso de administrador' }, { status: 400 })
      }
      if (typeof data.hash !== 'string' || typeof data.salt !== 'string') {
        const [old] = await sql`SELECT data FROM app_docs WHERE path = ${doc.path}`
        if (!old) return json({ error: 'Senha obrigatória para novo usuário' }, { status: 400 })
        data.salt = old.data.salt
        data.hash = old.data.hash
      }
    }

    await sql`
      INSERT INTO app_docs (path, col, data, updated_at)
      VALUES (${doc.path}, ${doc.col}, ${JSON.stringify(data)}::jsonb, clock_timestamp())
      ON CONFLICT (path) DO UPDATE SET data = EXCLUDED.data, updated_at = clock_timestamp()`
    return json({ ok: true })
  } catch (e) {
    console.error('db write error', e)
    return json({ error: 'Falha no servidor' }, { status: 500 })
  }
}

export async function DELETE(request) {
  try {
    const { error, user, doc } = await writeCheck(request)
    if (error) return error
    if (doc.top === 'usuarios' && doc.segs[1] === user.id) {
      return json({ error: 'Você não pode apagar a si mesmo' }, { status: 400 })
    }
    await sql`DELETE FROM app_docs WHERE path = ${doc.path}`
    return json({ ok: true })
  } catch (e) {
    console.error('db delete error', e)
    return json({ error: 'Falha no servidor' }, { status: 500 })
  }
}
