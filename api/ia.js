import { streamText } from 'ai'
import { getSession, json, sameOrigin } from './_lib/core.js'

export const maxDuration = 60

export async function POST(request) {
  if (!sameOrigin(request)) return json({ error: 'Origem não permitida' }, { status: 403 })
  const user = await getSession(request)
  if (!user) return json({ error: 'Não autenticado' }, { status: 401 })

  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: 'Requisição inválida' }, { status: 400 })
  }
  const list = Array.isArray(body && body.messages) ? body.messages.slice(-12) : []
  const messages = list
    .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
    .map((m) => ({ role: m.role, content: m.content.slice(0, 30000) }))
  if (!messages.length || messages[messages.length - 1].role !== 'user') {
    return json({ error: 'Mensagem inválida' }, { status: 400 })
  }

  const result = streamText({
    model: 'openai/gpt-5.4-mini',
    messages,
    maxOutputTokens: 2000,
  })
  return result.toTextStreamResponse({ headers: { 'Cache-Control': 'no-store' } })
}
