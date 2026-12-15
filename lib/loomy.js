// lib/loomy.js — Loomy 每日积分领取接口（移植自 loomy-daily-checkin v4.0.0）
//
//   GET  https://loomy.xunfei.cn/api/workspace/auth/points-summary
//   POST https://loomy.xunfei.cn/api/workspace/points/daily-check-in   body {"businessDate":"YYYY-MM-DD"}
//
// 鉴权支持两种方式：
//   1. 用户自己提供的登录会话（token 与 Authorization: Bearer 两种头都带）
//   2. 自动读取本机 Loomy 客户端登录后的 Cookie（loomy_web_session）
// 注意：Loomy 客户端运行时会独占锁住自己的 Cookies 数据库，自动读取需先退出 Loomy。
// 每天最多成功领取 1 次；今日已领取时只读概览、不再发领取请求；
// 每日网络尝试上限 3 次，由本地状态文件计数；写请求失败不自动重放。

import { createDecipheriv } from 'node:crypto'
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const runExec = promisify(execFile)

const WORKSPACE_BASE = 'https://loomy.xunfei.cn'
const SUMMARY_PATH = '/api/workspace/auth/points-summary'
const CLAIM_PATH = '/api/workspace/points/daily-check-in'
const TIMEOUT_MS = 20_000
export const MAX_DAILY_ATTEMPTS = 3
const AUTH_CODES = new Set(['UNAUTHENTICATED', '010002', '020002'])
const LOCAL_COOKIE_NAME = 'loomy_web_session'

export function configDir(home = homedir()) {
  return join(home, '.config', 'loomy-daily-checkin')
}

export function defaultSessionPath(home = homedir()) {
  return join(configDir(home), 'session.json')
}

function attemptsPath(env = process.env) {
  const override = String(env.LOOMY_BOX_STATE_DIR || '').trim()
  return join(override || configDir(), 'box-attempts.json')
}

export function loomyDataDir(env = process.env, override = '') {
  const custom = String(override || '').trim()
  if (custom) return custom
  const fromEnv = String(env.LOOMY_DATA_DIR || '').trim()
  if (fromEnv) return fromEnv
  return join(homedir(), '.loomy')
}

/** 本地日期 YYYY-MM-DD（与 loomy-daily-checkin 默认口径一致） */
export function localDateKey(date = new Date()) {
  const y = date.getFullYear()
  const m = String(date.getMonth() + 1).padStart(2, '0')
  const d = String(date.getDate()).padStart(2, '0')
  return `${y}-${m}-${d}`
}

export function formatNumber(value) {
  if (value === null || value === undefined || value === '') return '—'
  const num = Number(value)
  if (!Number.isFinite(num)) return String(value)
  return num.toLocaleString('en-US')
}

export function formatReset(value) {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return String(value)
  const mm = String(d.getMonth() + 1).padStart(2, '0')
  const dd = String(d.getDate()).padStart(2, '0')
  const hh = String(d.getHours()).padStart(2, '0')
  const mi = String(d.getMinutes()).padStart(2, '0')
  return `${mm}-${dd} ${hh}:${mi}`
}

// --------------------------------------------------------------------------
// 本地 Loomy Cookie 读取（Windows Chromium v10/v11 用 DPAPI 解密）
// --------------------------------------------------------------------------

async function winKey(root) {
  const state = JSON.parse(await readFile(join(root, 'Local State'), 'utf8'))
  const enc = Buffer.from(state.os_crypt?.encrypted_key ?? '', 'base64')
  if (enc.subarray(0, 5).toString() !== 'DPAPI') throw new Error('Local State 里没有能用的 Cookie 密钥')
  const script = "Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String($env:BML_BLOB); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser'))"
  const r = await runExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    env: { ...process.env, BML_BLOB: enc.subarray(5).toString('base64') },
    timeout: 30_000,
  }).then(
    (out) => ({ ok: true, stdout: out.stdout || '', stderr: out.stderr || '' }),
    (error) => ({ ok: false, stdout: '', stderr: String((error && error.stderr) || (error && error.message) || error) }),
  )
  if (!r.ok || !r.stdout.trim()) throw new Error(`解不开 Cookie 密钥：${r.stderr.trim() || 'PowerShell 没有返回结果'}`)
  return Buffer.from(r.stdout.trim(), 'base64')
}

function decryptChromiumCookie(enc, key, dbVersion) {
  const tag = enc.subarray(0, 3).toString()
  if (tag !== 'v10' && tag !== 'v11') return null
  const nonce = enc.subarray(3, 15)
  const body = enc.subarray(15, enc.length - 16)
  const d = createDecipheriv('aes-256-gcm', key, nonce)
  d.setAuthTag(enc.subarray(enc.length - 16))
  const plain = Buffer.concat([d.update(body), d.final()])
  return (dbVersion >= 24 ? plain.subarray(32) : plain).toString('utf8')
}

async function cookieDbCandidates(dataDir) {
  const out = []
  const add = (p) => { if (existsSync(p) && !out.includes(p)) out.push(p) }
  add(join(dataDir, 'Partitions', 'loomy-auth', 'Network', 'Cookies'))
  add(join(dataDir, 'Partitions', 'loomy-auth', 'Cookies'))
  let parts = []
  try { parts = await readdir(join(dataDir, 'Partitions'), { withFileTypes: true }) } catch { /* 无 Partitions */ }
  for (const ent of parts) {
    if (!ent.isDirectory() || ent.name === 'loomy-auth') continue
    add(join(dataDir, 'Partitions', ent.name, 'Network', 'Cookies'))
    add(join(dataDir, 'Partitions', ent.name, 'Cookies'))
  }
  add(join(dataDir, 'Network', 'Cookies'))
  add(join(dataDir, 'Cookies'))
  return out
}

let sqliteModule = null
async function loadSqlite() {
  if (sqliteModule) return sqliteModule
  const orig = process.emitWarning
  process.emitWarning = (warning, ...rest) => {
    const text = typeof warning === 'string' ? warning : (warning && warning.message) || ''
    if (/SQLite is an experimental feature/i.test(text)) return
    return orig.call(process, warning, ...rest)
  }
  try {
    sqliteModule = await import('node:sqlite')
  } catch {
    throw new Error('当前 Node 版本读不了 SQLite（需要 22.13+），请在参数窗口粘贴 Loomy 登录会话')
  } finally {
    process.emitWarning = orig
  }
  return sqliteModule
}

function isLockError(error) {
  const code = error && error.code
  return code === 'EBUSY' || code === 'EPERM' || code === 'EACCES' || /busy|locked|permission denied|另一个程序/i.test(String((error && error.message) || ''))
}

async function readLocalCookieDb(dbPath, dataDir, keyRef) {
  const { DatabaseSync } = await loadSqlite()
  const tmp = await mkdtemp(join(tmpdir(), 'bm-loomy-'))
  try {
    const copy = join(tmp, 'Cookies')
    await copyFile(dbPath, copy)
    for (const ext of ['-journal', '-wal', '-shm']) await copyFile(dbPath + ext, copy + ext).catch(() => {})
    const db = new DatabaseSync(copy, { readOnly: true })
    try {
      const rows = db.prepare(
        "SELECT host_key, name, value, hex(encrypted_value) AS ev FROM cookies WHERE name = ?",
      ).all(LOCAL_COOKIE_NAME)
      let version = 0
      try { version = Number(db.prepare("select value from meta where key = 'version'").get()?.value) || 0 } catch { /* 忽略 */ }
      return { rows, version }
    } finally {
      try { db.close() } catch { /* 忽略 */ }
    }
  } finally {
    await rm(tmp, { recursive: true, force: true }).catch(() => {})
  }
}

/** 自动读取本机 Loomy 客户端登录后的 loomy_web_session Cookie（需先退出 Loomy） */
export async function loadLoomyCookie(env = process.env, override = '') {
  const dataDir = loomyDataDir(env, override)
  if (!existsSync(dataDir)) {
    throw new Error(`没找到 Loomy 数据目录（${dataDir}）；请确认已安装并登录 Loomy 客户端，或在参数窗口粘贴登录会话`)
  }
  const dbs = await cookieDbCandidates(dataDir)
  if (!dbs.length) {
    throw new Error(`没找到 Loomy 的 Cookies 数据库（${dataDir}）；请确认已安装并登录 Loomy 客户端，或在参数窗口粘贴登录会话`)
  }

  const found = []
  const lockErrors = []
  const otherErrors = []
  for (const dbPath of dbs) {
    try {
      const { rows, version } = await readLocalCookieDb(dbPath, dataDir, null)
      for (const r of rows) found.push({ ...r, version, dbPath })
    } catch (error) {
      if (isLockError(error)) lockErrors.push(`${dbPath}：${error.message}`)
      else otherErrors.push(`${dbPath}：${error.message}`)
    }
  }

  if (!found.length) {
    if (lockErrors.length) {
      throw new Error('检测到 Loomy 客户端正在运行，无法读取本机登录 Cookie（数据库被占用）。请完全退出 Loomy 后重试，或在参数窗口粘贴 Loomy 登录会话')
    }
    if (otherErrors.length) {
      throw new Error(`读取 Loomy 登录数据失败：${otherErrors[0]}；请在参数窗口粘贴 Loomy 登录会话`)
    }
    throw new Error('Loomy 的 Cookies 里没有找到 loomy_web_session，请先在 Loomy 客户端登录一次，或在参数窗口粘贴登录会话')
  }

  let key = null
  let unreadable = 0
  const decrypted = []
  for (const r of found) {
    let value = r.value && String(r.value).length > 0 ? String(r.value) : null
    if (!value && r.ev) {
      try {
        if (!key) key = await winKey(dataDir)
        value = decryptChromiumCookie(Buffer.from(r.ev, 'hex'), key, r.version)
      } catch { value = null }
    }
    if (!value) { unreadable += 1; continue }
    decrypted.push({ host_key: r.host_key, value })
  }
  if (!decrypted.length) {
    throw new Error(`Loomy 的 loomy_web_session 读不出来（${unreadable} 条，可能是新的加密方式）；请重新登录 Loomy 或在参数窗口粘贴登录会话`)
  }
  const pick = decrypted.find(r => r.host_key === 'loomy.xunfei.cn')
    || decrypted.find(r => String(r.host_key || '').endsWith('xunfei.cn'))
    || decrypted[0]
  return {
    cookie: `${LOCAL_COOKIE_NAME}=${pick.value}`,
    source: `本机 Loomy 登录（${pick.host_key}）`,
    dataDir,
  }
}

// --------------------------------------------------------------------------
// 会话解析
// --------------------------------------------------------------------------

async function loadSessionFile(file) {
  try {
    const raw = await readFile(file, 'utf8')
    const data = JSON.parse(raw)
    if (typeof data === 'string') return data.trim() || null
    if (data && typeof data === 'object' && typeof data.session === 'string') return data.session.trim() || null
    return null
  } catch {
    try {
      const raw = (await readFile(file, 'utf8')).trim()
      if (raw && !raw.startsWith('{') && !raw.startsWith('[')) return raw
    } catch { /* 忽略 */ }
    return null
  }
}

function looksLikeCookie(text) {
  const s = String(text || '').trim()
  return /(?:^|;\s*)loomy_web_session\s*=/i.test(s.replace(/^\s*cookie\s*:\s*/i, ''))
}

function normalizeCookieInput(text) {
  return String(text || '').trim().replace(/^\s*cookie\s*:\s*/i, '').replace(/[\r\n]+/g, ' ').replace(/\s*;\s*/g, '; ').replace(/;\s*$/, '')
}

/**
 * 如果 Loomy 客户端正在运行，就先关闭它（优先正常关闭窗口，超时后强制结束进程）。
 * 自动读取本机登录 Cookie 前调用：Loomy 运行时会独占锁住 Cookies 数据库。
 */
export async function closeLoomyClient({ waitSeconds = 6 } = {}) {
  if (process.platform !== 'win32') return { wasRunning: false, ok: true, forced: false }
  const script = [
    "$p = Get-Process -Name 'Loomy' -ErrorAction SilentlyContinue",
    "if (-not $p) { Write-Output 'NONE'; exit 0 }",
    "$sent = $false",
    "foreach ($x in $p) { try { if ($x.MainWindowHandle -ne 0) { if ($x.CloseMainWindow()) { $sent = $true } } } catch {} }",
    `if ($sent) { $deadline = (Get-Date).AddSeconds(${waitSeconds}); while ((Get-Date) -lt $deadline) { $left = Get-Process -Name 'Loomy' -ErrorAction SilentlyContinue; if (-not $left) { Write-Output 'CLOSED'; exit 0 }; Start-Sleep -Milliseconds 300 } }`,
    "Get-Process -Name 'Loomy' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue",
    "Start-Sleep -Milliseconds 900",
    "if (Get-Process -Name 'Loomy' -ErrorAction SilentlyContinue) { Write-Output 'FAILED' } else { Write-Output 'FORCED' }",
  ].join('; ')
  try {
    const out = await runExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: (waitSeconds + 8) * 1000 })
    const result = String(out.stdout || '').trim().split(/\r?\n/).pop()
    if (result === 'NONE') return { wasRunning: false, ok: true, forced: false }
    if (result === 'CLOSED') return { wasRunning: true, ok: true, forced: false }
    if (result === 'FORCED') return { wasRunning: true, ok: true, forced: true }
    return { wasRunning: true, ok: false, forced: false, error: '关闭 Loomy 客户端失败' }
  } catch (error) {
    return { wasRunning: false, ok: false, forced: false, error: String((error && error.message) || error) }
  }
}

/**
 * 解析登录凭据：
 * 参数 > 会话文件 > 环境变量 LOOMY_SESSION > 默认配置文件 > 自动读取本机 Loomy Cookie
 * 返回 { token } 或 { cookie } 或 { error }
 */
export async function resolveSession({ sessionParam = '', sessionFile = '', dataDir = '', env = process.env, autoLocal = true } = {}) {
  const direct = String(sessionParam || '').trim()
  if (direct) {
    if (looksLikeCookie(direct)) return { cookie: normalizeCookieInput(direct), source: '参数窗口填写的 Cookie' }
    return { token: direct, source: '参数窗口填写的会话' }
  }

  const file = String(sessionFile || '').trim()
  if (file) {
    const value = await loadSessionFile(file)
    if (!value) return { error: `会话文件读不出有效会话（${file}）` }
    if (looksLikeCookie(value)) return { cookie: normalizeCookieInput(value), source: '会话文件（Cookie）' }
    return { token: value, source: '会话文件' }
  }

  const envToken = String(env.LOOMY_SESSION || '').trim()
  if (envToken) {
    if (looksLikeCookie(envToken)) return { cookie: normalizeCookieInput(envToken), source: '环境变量 LOOMY_SESSION（Cookie）' }
    return { token: envToken, source: '环境变量 LOOMY_SESSION' }
  }

  const fallback = defaultSessionPath()
  if (existsSync(fallback)) {
    const value = await loadSessionFile(fallback)
    if (value) {
      if (looksLikeCookie(value)) return { cookie: normalizeCookieInput(value), source: '默认配置文件（Cookie）' }
      return { token: value, source: '默认配置文件' }
    }
  }

  if (autoLocal) {
    try {
      const localDir = loomyDataDir(env, dataDir)
      let notice = ''
      if (existsSync(localDir)) {
        const closed = await closeLoomyClient()
        if (closed.wasRunning && !closed.ok) {
          return { error: closed.error || '检测到 Loomy 正在运行，但关闭失败；请手动退出 Loomy 后重试，或在参数窗口粘贴登录会话' }
        }
        if (closed.wasRunning) {
          notice = closed.forced
            ? '检测到 Loomy 客户端正在运行，已强制关闭后读取本机登录'
            : '检测到 Loomy 客户端正在运行，已关闭后读取本机登录'
        }
      }
      const local = await loadLoomyCookie(env, dataDir)
      return { cookie: local.cookie, source: local.source, ...(notice ? { notice } : {}) }
    } catch (error) {
      return { error: (error && error.message) || String(error) }
    }
  }
  return {}
}

// --------------------------------------------------------------------------
// 接口调用
// --------------------------------------------------------------------------

function authHeaders(auth) {
  const a = typeof auth === 'string' ? { token: auth } : (auth || {})
  if (a.cookie) {
    return {
      Cookie: a.cookie,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    }
  }
  return {
    token: a.token,
    Authorization: `Bearer ${a.token}`,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  }
}

async function parseBody(response) {
  const text = await response.text()
  try {
    const json = text ? JSON.parse(text) : null
    if (json && typeof json === 'object' && !Array.isArray(json)) return json
    return { _unparsed: true, _raw_head: String(json ?? text).slice(0, 200) }
  } catch {
    return { _unparsed: true, _raw_head: text.slice(0, 200) }
  }
}

async function httpJson(method, url, { auth, body, timeoutMs = TIMEOUT_MS } = {}) {
  const response = await fetch(url, {
    method,
    headers: authHeaders(auth),
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(timeoutMs),
  })
  return { status: response.status, payload: await parseBody(response) }
}

export async function readSummary(auth) {
  return httpJson('GET', WORKSPACE_BASE + SUMMARY_PATH, { auth })
}

export async function claimDay(auth, businessDate) {
  return httpJson('POST', WORKSPACE_BASE + CLAIM_PATH, { auth, body: { businessDate } })
}

const dataOf = (payload) => (payload && typeof payload.data === 'object' && payload.data ? payload.data : {})
const checkinBlock = (data) => (data && typeof data.dailyCheckIn === 'object' && data.dailyCheckIn ? data.dailyCheckIn : {})

function isAuthExpired(status, payload) {
  const code = String((payload && payload.code) || '')
  return status === 401 || AUTH_CODES.has(code)
}

/** 把一次领取响应映射成稳定状态名 */
export function classifyClaim(httpStatus, claimPayload, before, after) {
  const code = String((claimPayload && claimPayload.code) || '')

  if (httpStatus === 401 || AUTH_CODES.has(code)) return 'session_expired'
  if (code === 'FREE_REWARD_VERIFICATION_REQUIRED') return 'verification_required'
  if (httpStatus === 404) return 'service_rejected'
  if (httpStatus >= 500 || (claimPayload && claimPayload._unparsed)) return 'unknown_result'
  if (!claimPayload || claimPayload.success !== true || (code !== '' && code !== '000000')) {
    return (httpStatus >= 400 || code) ? 'service_rejected' : 'unknown_result'
  }

  const afterBlock = checkinBlock(after)
  const beforeBlock = checkinBlock(before)
  if (afterBlock.status === 'claimed') {
    if (beforeBlock.status === 'claimed') return 'already_claimed_today'
    return 'claimed'
  }
  return 'unknown_result'
}

async function readAttempts(today, env) {
  try {
    const doc = JSON.parse(await readFile(attemptsPath(env), 'utf8'))
    if (doc && doc.date === today && Number.isFinite(Number(doc.attempts))) return Number(doc.attempts)
  } catch { /* 不存在或损坏按 0 次 */ }
  return 0
}

async function bumpAttempts(today, env) {
  const current = await readAttempts(today, env)
  const next = current + 1
  const file = attemptsPath(env)
  try {
    await mkdir(dirname(file), { recursive: true })
    await writeFile(file, JSON.stringify({ date: today, attempts: next }, null, 2), 'utf8')
  } catch { /* 状态文件写不了也不影响本次领取 */ }
  return next
}

function messageFor(status, businessDate, amount) {
  if (status === 'claimed') return `已领取 ${businessDate} 的 ${formatNumber(amount)} 积分（当日有效）。`
  if (status === 'already_claimed_today') return `今日已领取（${businessDate}），本次未重复发送请求。`
  if (status === 'verification_required') return '服务端要求人机校验，请在 Loomy 客户端手动点「立即领取」。'
  if (status === 'session_expired') return '登录会话已失效，请重新登录 Loomy 或更新会话后再试。'
  if (status === 'service_rejected') return '服务端拒绝本次请求，已停止，不自动重试。'
  if (status === 'network_error') return '领取请求失败，本次未确认结果；写请求不自动重放，请到客户端核实。'
  return '无法解析响应，建议到官方客户端核实。'
}

/** 执行一次 Loomy 每日领取 */
export async function runLoomyClaim({ token, cookie, dryRun = false, env = process.env } = {}) {
  const auth = cookie ? { cookie } : { token }
  const today = localDateKey()
  const attempts = await readAttempts(today, env)
  if (attempts >= MAX_DAILY_ATTEMPTS) {
    return {
      ok: false, status: 'daily_attempt_limit', businessDate: today,
      attemptsToday: attempts, dailyAttemptLimit: MAX_DAILY_ATTEMPTS,
      message: `今日领取尝试已达上限 ${MAX_DAILY_ATTEMPTS} 次，本次不再发送请求。`,
    }
  }

  let beforeResp
  try {
    beforeResp = await readSummary(auth)
  } catch (error) {
    return {
      ok: false, status: 'network_error', businessDate: today,
      message: '积分概览请求失败，本次未确认结果，未发送领取请求。',
      errorType: (error && error.name) || 'Error',
    }
  }
  if (isAuthExpired(beforeResp.status, beforeResp.payload)) {
    return { ok: false, status: 'session_expired', businessDate: today, message: messageFor('session_expired') }
  }

  const before = dataOf(beforeResp.payload)
  const beforeBlock = checkinBlock(before)

  if (beforeBlock.status === 'claimed') {
    return {
      ok: true, status: 'already_claimed_today', businessDate: today,
      amount: beforeBlock.amount, dailyBefore: before.daily, dailyAfter: before.daily,
      checkinBefore: 'claimed', checkinAfter: 'claimed',
      permanent: before.permanent, resetsAt: beforeBlock.resetsAt,
      message: messageFor('already_claimed_today', today, beforeBlock.amount),
    }
  }

  if (dryRun) {
    return {
      ok: true, status: 'dry_run', businessDate: today,
      amount: beforeBlock.amount, checkinBefore: beforeBlock.status,
      dailyBefore: before.daily, permanent: before.permanent, resetsAt: beforeBlock.resetsAt,
      message: `预演：未发送领取请求。当前签到状态：${beforeBlock.status || '未知'}；当日额度 ${formatNumber(before.daily)}，今日可领 ${formatNumber(beforeBlock.amount)}。`,
    }
  }

  const attemptNo = await bumpAttempts(today, env)
  let claimResp
  try {
    claimResp = await claimDay(auth, today)
  } catch (error) {
    return {
      ok: false, status: 'network_error', businessDate: today,
      attemptsToday: attemptNo, dailyAttemptLimit: MAX_DAILY_ATTEMPTS,
      message: messageFor('network_error'), errorType: (error && error.name) || 'Error',
    }
  }

  let after = before
  if (claimResp.status === 200) {
    try {
      const afterResp = await readSummary(auth)
      after = dataOf(afterResp.payload)
    } catch { after = {} }
  }

  const status = classifyClaim(claimResp.status, claimResp.payload, before, after)
  const afterBlock = checkinBlock(after)
  const ok = status === 'claimed' || status === 'already_claimed_today'
  return {
    ok, status, businessDate: today,
    amount: afterBlock.amount || beforeBlock.amount,
    dailyBefore: before.daily,
    dailyAfter: after.daily !== undefined ? after.daily : before.daily,
    checkinBefore: beforeBlock.status,
    checkinAfter: afterBlock.status,
    permanent: after.permanent !== undefined ? after.permanent : before.permanent,
    resetsAt: afterBlock.resetsAt || beforeBlock.resetsAt,
    attemptsToday: attemptNo,
    dailyAttemptLimit: MAX_DAILY_ATTEMPTS,
    httpStatus: claimResp.status,
    message: messageFor(status, today, afterBlock.amount || beforeBlock.amount),
  }
}