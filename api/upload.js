import { handleUpload } from '@vercel/blob/client'
import { getSession, json, sameOrigin } from './_lib/core.js'

export async function POST(request) {
  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: 'Requisição inválida' }, { status: 400 })
  }
  try {
    const result = await handleUpload({
      body,
      request,
      onBeforeGenerateToken: async (pathname) => {
        if (!sameOrigin(request)) throw new Error('Origem não permitida')
        const user = await getSession(request)
        if (!user) throw new Error('Não autenticado')
        const prefix = `m_${user.id}_`
        if (!pathname.startsWith(prefix) || !/^[A-Za-z0-9._-]{1,150}$/.test(pathname)) {
          throw new Error('Nome de arquivo inválido')
        }
        return {
          allowedContentTypes: ['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'video/mp4', 'video/webm', 'video/quicktime'],
          maximumSizeInBytes: 32 * 1024 * 1024,
          addRandomSuffix: true,
          tokenPayload: JSON.stringify({ uid: user.id }),
        }
      },
      onUploadCompleted: async () => {},
    })
    return json(result)
  } catch (e) {
    return json({ error: e instanceof Error ? e.message : 'Falha no envio' }, { status: 400 })
  }
}
