import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { Readable } from 'node:stream'
import { extname, join, normalize } from 'node:path'

const ROOT = process.cwd()
const PORT = Number(process.env.PORT) || 3000
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' }
const STATIC = new Set(['/index.html'])

async function runApi(name, req, url) {
  const mod = await import(`./api/${name}.js`)
  const handler = mod[req.method]
  if (!handler) return new Response('Method not allowed', { status: 405 })
  const hasBody = !['GET', 'HEAD'].includes(req.method)
  const request = new Request(url, {
    method: req.method,
    headers: Object.entries(req.headers).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, v]])),
    body: hasBody ? Readable.toWeb(req) : undefined,
    duplex: hasBody ? 'half' : undefined,
  })
  return handler(request)
}

createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`)
    let path = url.pathname
    const blob = path.match(/^\/_blob\/([^/]+)$/)
    if (blob) {
      url.pathname = '/api/blob'
      url.searchParams.set('id', blob[1])
      path = url.pathname
    }
    const api = path.match(/^\/api\/([a-z]+)$/)
    if (api) {
      const response = await runApi(api[1], req, url)
      const headers = {}
      response.headers.forEach((v, k) => {
        if (k !== 'set-cookie') headers[k] = v
      })
      const cookies = response.headers.getSetCookie()
      if (cookies.length) headers['set-cookie'] = cookies
      res.writeHead(response.status, headers)
      if (response.body) Readable.fromWeb(response.body).pipe(res)
      else res.end()
      return
    }
    if (path === '/') path = '/index.html'
    if (!STATIC.has(normalize(path))) {
      res.writeHead(404).end('Not found')
      return
    }
    const file = await readFile(join(ROOT, path))
    res.writeHead(200, { 'Content-Type': TYPES[extname(path)] || 'application/octet-stream' })
    res.end(file)
  } catch (e) {
    console.error(e)
    if (!res.headersSent) res.writeHead(500)
    res.end('Server error')
  }
}).listen(PORT, '0.0.0.0', () => console.log(`IABE dev server on http://localhost:${PORT}`))
