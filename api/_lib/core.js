import { neon } from '@neondatabase/serverless'
import { createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto'

export const sql = neon(process.env.DATABASE_URL)

const COOKIE = 'iabe_s'
const MAX_AGE = 60 * 60 * 24 * 30

let ready = null
function ensure() {
  if (!ready) {
    ready = (async () => {
      await sql`CREATE TABLE IF NOT EXISTS app_docs (
        path text PRIMARY KEY,
        col text NOT NULL,
        data jsonb NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now()
      )`
      await sql`CREATE INDEX IF NOT EXISTS app_docs_col_idx ON app_docs (col)`
      await sql`CREATE TABLE IF NOT EXISTS app_secret (id int PRIMARY KEY, value text NOT NULL)`
      await sql`INSERT INTO app_secret (id, value) VALUES (1, ${randomBytes(32).toString('hex')}) ON CONFLICT (id) DO NOTHING`
      const [row] = await sql`SELECT value FROM app_secret WHERE id = 1`
      return row.value
    })().catch((e) => {
      ready = null
      throw e
    })
  }
  return ready
}
export const secret = ensure

export function json(data, init = {}) {
  const headers = new Headers(init.headers)
  headers.set('Content-Type', 'application/json')
  headers.set('Cache-Control', 'private, no-store')
  return new Response(JSON.stringify(data), { ...init, headers })
}

export function normU(u) {
  return String(u).trim().toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '')
}

export function hashPw(pw, salt) {
  return pbkdf2Sync(pw, Buffer.from(salt, 'hex'), 100000, 32, 'sha256').toString('hex')
}

export function sameHash(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a), Buffer.from(b))
}

function sign(payload, key) {
  return createHmac('sha256', key).update(payload).digest('base64url')
}

export async function sessionCookie(userId) {
  const key = await secret()
  const payload = Buffer.from(JSON.stringify({ uid: userId, exp: Date.now() + MAX_AGE * 1000 })).toString('base64url')
  return `${COOKIE}=${payload}.${sign(payload, key)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${MAX_AGE}`
}

export function clearCookie() {
  return `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`
}

function readCookie(request) {
  const raw = request.headers.get('cookie') || ''
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === COOKIE) return v.join('=')
  }
  return null
}

export async function getSession(request) {
  const token = readCookie(request)
  if (!token) return null
  const [payload, sig] = token.split('.')
  if (!payload || !sig) return null
  const key = await secret()
  const expected = sign(payload, key)
  if (!sameHash(sig, expected)) return null
  let data
  try {
    data = JSON.parse(Buffer.from(payload, 'base64url').toString())
  } catch {
    return null
  }
  if (!data || typeof data.uid !== 'string' || !(data.exp > Date.now())) return null
  const [row] = await sql`SELECT data FROM app_docs WHERE path = ${'usuarios/' + data.uid}`
  if (!row) return null
  return { id: data.uid, u: row.data.u, role: row.data.role === 'admin' ? 'admin' : 'user' }
}

export function sameOrigin(request) {
  const origin = request.headers.get('origin')
  if (!origin || origin === 'null') return false
  let host
  try {
    host = new URL(origin).host
  } catch {
    return false
  }
  const hosts = [request.headers.get('x-forwarded-host'), request.headers.get('host')].filter(Boolean)
  return hosts.includes(host)
}

export function publicUser(s) {
  return s ? { id: s.id, u: s.u, role: s.role } : null
}
