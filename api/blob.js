import { get } from '@vercel/blob'
import { getSession } from './_lib/core.js'

const NAME = /^m_[a-f0-9]{16}_[A-Za-z0-9._-]{1,150}$/

export async function GET(request) {
  try {
    const user = await getSession(request)
    if (!user) return new Response('Não autenticado', { status: 401 })
    const id = new URL(request.url).searchParams.get('id')
    if (!id || !NAME.test(id)) return new Response('Não encontrado', { status: 404 })

    const result = await get(id, {
      access: 'private',
      ifNoneMatch: request.headers.get('if-none-match') ?? undefined,
    })
    if (!result) return new Response('Não encontrado', { status: 404 })
    if (result.statusCode === 304) {
      return new Response(null, {
        status: 304,
        headers: { ETag: result.blob.etag, 'Cache-Control': 'private, no-cache' },
      })
    }
    const type = result.blob.contentType || 'application/octet-stream'
    const headers = new Headers({
      'Content-Type': type,
      'X-Content-Type-Options': 'nosniff',
      ETag: result.blob.etag,
      'Cache-Control': 'private, no-cache',
    })
    if (!/^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm|quicktime))$/.test(type)) {
      headers.set('Content-Disposition', 'attachment')
    }
    return new Response(result.stream, { headers })
  } catch (e) {
    console.error('blob read error', e)
    return new Response('Falha ao carregar arquivo', { status: 500 })
  }
}
