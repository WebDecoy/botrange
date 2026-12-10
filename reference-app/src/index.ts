import { serve, type HttpBindings } from '@hono/node-server'
import { Hono } from 'hono'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import initSqlJs from 'sql.js/dist/sql-wasm-inline.js'

const BUILD_VERSION = 'reference.v3'
const BOTD_VERSION = '2.0.0'
const CADDY_VERSION = '2.11.9'
const CORAZA_CADDY_VERSION = '2.6.2'
const CORAZA_VERSION = '3.8.1'
const CRS_VERSION = '4.25.0'

const SQL = await initSqlJs()
const db = new SQL.Database()
db.run(`
  CREATE TABLE accounts (username TEXT PRIMARY KEY, password TEXT NOT NULL);
  CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT);
  CREATE TABLE requests (client TEXT NOT NULL, user_agent TEXT NOT NULL, observed_at INTEGER NOT NULL);
`)

const botdPath = process.env.BOTRANGE_BOTD_ASSET || '/usr/share/botrange/botd.esm.js'
let botd = new Uint8Array()
try {
  botd = await readFile(botdPath)
} catch (error) {
  if (process.env.NODE_ENV !== 'test') throw error
}

type Bindings = HttpBindings
const app = new Hono<{ Bindings: Bindings }>()

function scalar(sql: string, values: unknown[] = []): unknown {
  const statement = db.prepare(sql)
  try {
    statement.bind(values)
    if (!statement.step()) return undefined
    return Object.values(statement.getAsObject())[0]
  } finally {
    statement.free()
  }
}

function isControlPath(path: string): boolean {
  return path === '/healthz' || path.startsWith('/assets/') || path.startsWith('/_botrange/')
}

function isLoopback(remote: string | undefined): boolean {
  return remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1'
}

function classify(path: string, userAgent: string, client: string): { classification: string, action: string, score: number, signal: string } {
  const now = Date.now()
  db.run('DELETE FROM requests WHERE observed_at < ?', [now - 10_000])
  db.run('INSERT INTO requests(client, user_agent, observed_at) VALUES (?, ?, ?)', [client, userAgent, now])
  const count = Number(scalar('SELECT COUNT(*) FROM requests WHERE client = ? AND user_agent = ?', [client, userAgent]) || 0)
  let result = { classification: 'unknown', action: 'allow', score: 0.1, signal: 'insufficient-evidence' }
  const ua = userAgent.toLowerCase()
  if (ua.includes('botrange') || ua.includes('go-http-client') || ua.includes('curl/')) {
    result = { classification: 'automation', action: 'monitor', score: 0.8, signal: 'automation-user-agent' }
  }
  if (path.startsWith('/.') || path.includes('swagger') || path.includes('backup')) {
    result = { classification: 'automation', action: 'monitor', score: 0.9, signal: 'footprinting-path' }
  }
  if (count >= 5) {
    result = { classification: 'automation', action: 'throttle', score: 0.97, signal: 'bounded-request-burst' }
  }
  return result
}

app.use('*', async (c, next) => {
  const path = new URL(c.req.url).pathname
  const client = c.env.incoming?.socket?.remoteAddress || 'unknown'
  const result = isControlPath(path)
    ? { classification: 'unknown', action: 'allow', score: 0, signal: 'control-plane' }
    : classify(path, c.req.header('user-agent') || '', client)
  c.header('X-BotRange-Reference-Classification', result.classification)
  c.header('X-BotRange-Reference-Action', result.action)
  c.header('X-BotRange-Reference-Score', result.score.toFixed(3))
  c.header('X-BotRange-Reference-Signal', result.signal)
  c.header('X-BotRange-Reference-Version', BUILD_VERSION)
  c.header('X-BotRange-Observer', 'target')
  c.header('Access-Control-Allow-Origin', '*')
  c.header('Access-Control-Expose-Headers', '*')
  c.header('Cache-Control', 'no-store')
  c.header('X-Content-Type-Options', 'nosniff')
  if (result.action === 'throttle') {
    c.header('Retry-After', '1')
    return c.text('rate limited by local reference detector\n', 429)
  }
  await next()
})

app.get('/healthz', (c) => c.json({
  status: 'ok', build: BUILD_VERSION, backend: 'typescript-hono-sqlite', topology: 'caddy-coraza',
  botd_version: BOTD_VERSION, botd_available: botd.length > 0, caddy_version: CADDY_VERSION,
  coraza_caddy_version: CORAZA_CADDY_VERSION, coraza_version: CORAZA_VERSION, crs_version: CRS_VERSION,
  node_version: process.version, hono_version: '5.0.0', sqlite_version: String(scalar('SELECT sqlite_version()')),
}))

app.get('/', (c) => c.html('<!doctype html><html><head><link rel="icon" href="data:,"></head><body><h1>BotRange reference target</h1><nav><a href="/catalog">Catalog</a><a href="/search?q=fixture">Search</a></nav></body></html>'))

app.get('/login', (c) => c.html('<!doctype html><html><body><h1>Local fixture login</h1><form method="post" action="/login"><label>Username <input id="username" name="username" autocomplete="username"></label><label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label><button id="login-submit" type="submit">Sign in</button></form></body></html>'))

app.post('/login', async (c) => {
  const form = await c.req.parseBody()
  const username = String(form.username || '')
  const password = String(form.password || '')
  const expected = scalar('SELECT password FROM accounts WHERE username = ?', [username])
  const authenticated = typeof expected === 'string' && expected === password
  if (authenticated && (c.req.header('accept') || '').includes('text/html')) {
    c.header('Set-Cookie', 'botrange_session=synthetic-authenticated; HttpOnly; SameSite=Strict; Path=/')
    return c.redirect('/account', 303)
  }
  return c.json({ authenticated }, authenticated ? 200 : 401)
})

app.get('/account', (c) => {
  if (!(c.req.header('cookie') || '').split(';').map((part) => part.trim()).includes('botrange_session=synthetic-authenticated')) {
    return c.text('authentication required\n', 401)
  }
  return c.html('<!doctype html><html><body><h1 id="auth-success">Authenticated local fixture</h1></body></html>')
})

app.post('/signup', async (c) => {
  const form = await c.req.parseBody()
  const username = String(form.username || '')
  const password = String(form.password || '')
  if (!username.startsWith('synthetic-')) return c.text('reference target accepts synthetic accounts only\n', 400)
  db.run('INSERT OR REPLACE INTO accounts(username, password) VALUES (?, ?)', [username, password])
  return c.json({ created: true }, 201)
})

app.post('/checkout', async (c) => {
  const form = await c.req.parseBody()
  if (String(form.payment_token || '') !== 'synthetic-payment-token') return c.text('synthetic payment token required\n', 400)
  db.run('INSERT INTO orders DEFAULT VALUES')
  return c.json({ order_id: `synthetic-${String(scalar('SELECT last_insert_rowid()'))}` }, 201)
})

app.post('/coupon', async (c) => {
  const form = await c.req.parseBody()
  const code = String(form.code || '')
  if (!code.startsWith('SYNTHETIC-')) return c.text('synthetic coupon namespace required\n', 400)
  return c.json({ valid: code === 'SYNTHETIC-VALID' })
})

app.post('/cart/reserve', async (c) => {
  const form = await c.req.parseBody()
  const sku = String(form.sku || '')
  if (!/^fixture-[1-4]$/.test(sku)) return c.text('synthetic fixture SKU required\n', 400)
  return c.json({ reserved: true, sku })
})

app.post('/expedite', async (c) => {
  const form = await c.req.parseBody()
  if (String(form.flow || '') !== 'synthetic-checkout') return c.text('synthetic flow required\n', 400)
  return c.json({ accepted: true, step: String(form.step || '') })
})

app.post('/contact', async (c) => {
  const form = await c.req.parseBody()
  if (String(form.marker || '') !== 'synthetic-botrange') return c.text('synthetic marker required\n', 400)
  return c.json({ accepted: true })
})

app.get('/search', (c) => c.json({ query: c.req.query('q') || '', results: ['fixture-one', 'fixture-two'] }))
app.get('/catalog', (c) => c.json({ products: [1, 2, 3, 4] }))
app.get('/products/:id', (c) => {
  const id = c.req.param('id')
  if (!/^[1-4]$/.test(id)) return c.notFound()
  return c.html(`<!doctype html><html><body><h1>Fixture product ${id}</h1></body></html>`)
})
app.get('/api/products/:id', (c) => {
  const id = c.req.param('id')
  if (!/^[1-4]$/.test(id)) return c.notFound()
  return c.json({ id, name: 'Fixture product' })
})

app.get('/assets/botd.esm.js', (c) => {
  if (botd.length === 0) return c.text('BotD asset unavailable in this build\n', 503)
  c.header('Content-Type', 'text/javascript; charset=utf-8')
  c.header('Cache-Control', 'public, max-age=31536000, immutable')
  c.header('X-BotD-Version', BOTD_VERSION)
  return c.body(botd)
})

app.post('/_botrange/reset', (c) => {
  if (!isLoopback(c.env.incoming?.socket?.remoteAddress)) return c.text('loopback only\n', 403)
  db.run('DELETE FROM requests; DELETE FROM accounts; DELETE FROM orders; DELETE FROM sqlite_sequence WHERE name = \'orders\';')
  return c.json({ reset: true })
})

app.get('/_botrange/state', (c) => {
  if (!isLoopback(c.env.incoming?.socket?.remoteAddress)) return c.text('loopback only\n', 403)
  const accounts = Number(scalar('SELECT COUNT(*) FROM accounts') || 0)
  const orders = Number(scalar('SELECT COUNT(*) FROM orders') || 0)
  const state_digest = createHash('sha256').update(`accounts=${accounts};orders=${orders}`).digest('hex')
  c.header('X-BotRange-State-Digest', state_digest)
  return c.json({ accounts, orders, state_digest })
})

app.get('/_botrange/conformance/oversized-gzip', (c) => {
  c.header('Content-Type', 'application/octet-stream')
  c.header('Content-Encoding', 'gzip')
  return c.body(gzipSync(Buffer.alloc(2 << 20, 'A')))
})

export default app

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const address = process.env.BOTRANGE_REFERENCE_LISTEN || '127.0.0.1:8083'
  const separator = address.lastIndexOf(':')
  const hostname = address.slice(0, separator) || '127.0.0.1'
  const port = Number(address.slice(separator + 1))
  const server = serve({ fetch: app.fetch, hostname, port })
  const close = () => server.close((error) => process.exit(error ? 1 : 0))
  process.on('SIGINT', close)
  process.on('SIGTERM', close)
}
