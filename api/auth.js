import { randomBytes } from 'node:crypto'
import {
  clearCookie,
  getSession,
  hashPw,
  json,
  normU,
  publicUser,
  sameHash,
  sameOrigin,
  secret,
  sessionCookie,
  sql,
} from './_lib/core.js'

async function noUsers() {
  const [row] = await sql`SELECT count(*)::int AS n FROM app_docs WHERE col = 'usuarios'`
  return row.n === 0
}

export async function GET(request) {
  try {
    await secret()
    const session = await getSession(request)
    return json({ setup: session ? false : await noUsers(), user: publicUser(session) })
  } catch (e) {
    console.error('auth status error', e)
    return json({ error: 'Falha no servidor' }, { status: 500 })
  }
}

export async function POST(request) {
  if (!sameOrigin(request)) return json({ error: 'Origem não permitida' }, { status: 403 })
  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: 'Requisição inválida' }, { status: 400 })
  }
  const action = body && body.action

  try {
    await secret()

    if (action === 'logout') {
      return json({ ok: true }, { headers: { 'Set-Cookie': clearCookie() } })
    }

    const u = typeof body.u === 'string' ? normU(body.u) : ''
    const pw = typeof body.pw === 'string' ? body.pw : ''
    if (!u || u.length > 60 || pw.length > 200) {
      return json({ error: 'Usuário ou senha incorretos' }, { status: 401 })
    }

    if (action === 'login') {
      const [row] = await sql`SELECT path, data FROM app_docs WHERE col = 'usuarios' AND data->>'u' = ${u} LIMIT 1`
      if (!row || !row.data.salt || !sameHash(hashPw(pw, row.data.salt), row.data.hash)) {
        return json({ error: 'Usuário ou senha incorretos' }, { status: 401 })
      }
      const id = row.path.split('/')[1]
      return json(
        { user: { id, u: row.data.u, role: row.data.role === 'admin' ? 'admin' : 'user' } },
        { headers: { 'Set-Cookie': await sessionCookie(id) } },
      )
    }

    if (action === 'setup') {
      if (pw.length < 6) return json({ error: 'Senha curta' }, { status: 400 })
      const id = randomBytes(8).toString('hex')
      const salt = randomBytes(16).toString('hex')
      const doc = { u, role: 'admin', salt, hash: hashPw(pw, salt), id }
      const results = await sql.transaction([
        sql`SELECT pg_advisory_xact_lock(724001)`,
        sql`INSERT INTO app_docs (path, col, data)
            SELECT ${'usuarios/' + id}, 'usuarios', ${JSON.stringify(doc)}::jsonb
            WHERE NOT EXISTS (SELECT 1 FROM app_docs WHERE col = 'usuarios')
            RETURNING path`,
      ])
      if (!results[1].length) return json({ error: 'O administrador já foi criado' }, { status: 409 })
      return json({ user: { id, u, role: 'admin' } }, { headers: { 'Set-Cookie': await sessionCookie(id) } })
    }

    return json({ error: 'Ação inválida' }, { status: 400 })
  } catch (e) {
    console.error('auth error', e)
    return json({ error: 'Falha no servidor' }, { status: 500 })
  }
}
