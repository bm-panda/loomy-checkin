#!/usr/bin/env node
// main.js — Loomy 每日积分领取（不忙盒子脚本入口）
//
// 读取盒子注入的参数 JSON（process.argv[2]）：
//   - 优先使用用户提供的 Loomy 登录会话（参数窗口 / 会话文件 / 环境变量 / 默认配置文件）
//   - 留空时自动读取本机 Loomy 客户端登录 Cookie（若 Loomy 正在运行会先自动关闭它）
//   - 先读积分概览；今日已领则不再请求；否则调用桌面端同款「立即领取」接口
// 会话值不会输出到日志或结果里。

import { readFileSync } from 'node:fs'
import { writeFile } from 'node:fs/promises'
import {
  MAX_DAILY_ATTEMPTS, formatNumber, formatReset, localDateKey, resolveSession, runLoomyClaim,
} from './lib/loomy.js'

const VERSION = '1.2.0'
const COUNTDOWN_SECONDS = 5

function readPayload() {
  const file = process.argv[2]
  if (!file) return {}
  try {
    return JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return {}
  }
}

function parseBool(value, fallback = false) {
  if (typeof value === 'boolean') return value
  if (typeof value === 'number') return value !== 0
  if (typeof value === 'string') {
    const v = value.trim().toLowerCase()
    if (['true', '1', 'yes', 'on'].includes(v)) return true
    if (['false', '0', 'no', 'off', ''].includes(v)) return false
  }
  return fallback
}

async function notify(apiBase, message, ok) {
  if (!apiBase) return
  try {
    const res = await fetch(`${String(apiBase).replace(/\/+$/, '')}/api/notify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        notify_type: ok ? 'success' : 'error',
        message: message.slice(0, 300),
      }),
      signal: AbortSignal.timeout(5000),
    })
    await res.text().catch(() => {})
  } catch { /* 通知失败不影响主流程 */ }
}

function waitIfInteractive(seconds) {
  const canKeySkip = Boolean(process.stdin.isTTY)
  return new Promise((resolve) => {
    let left = seconds
    let finished = false
    const width = 10
    const finish = () => {
      if (finished) return
      finished = true
      clearInterval(timer)
      if (canKeySkip) {
        process.stdin.removeListener('data', onKey)
        try { process.stdin.setRawMode?.(false) } catch { /* ignore */ }
        process.stdin.pause()
      }
      process.stdout.write(`\r${' '.repeat(60)}\r  已退出\n`)
      resolve()
    }
    const onKey = () => finish()
    if (canKeySkip) {
      process.stdin.setEncoding('utf8')
      try { process.stdin.setRawMode?.(true) } catch { /* ignore */ }
      process.stdin.resume()
      process.stdin.on('data', onKey)
    }
    const timer = setInterval(() => {
      left -= 1
      if (left <= 0) { finish(); return }
      const filled = Math.round(width * (seconds - left) / seconds)
      process.stdout.write(`\r  ${left}s ${'█'.repeat(filled)}${'░'.repeat(width - filled)}  ${canKeySkip ? '按任意键立即退出' : '即将退出'}`)
    }, 1000)
    process.stdout.write(`\r  ${seconds}s ${'░'.repeat(width)}  ${canKeySkip ? '按任意键立即退出' : '即将退出'}`)
  })
}

function printResult(result) {
  console.log(`  ${result.ok ? '✅' : '❌'} ${result.message}`)
  if (result.status === 'claimed' || result.status === 'already_claimed_today') {
    console.log(`  今日额度：${formatNumber(result.dailyBefore)} → ${formatNumber(result.dailyAfter)}`)
    console.log(`  永久积分：${formatNumber(result.permanent)}（签到只补当日额度，不计入永久积分）`)
    console.log(`  额度重置：${formatReset(result.resetsAt)}`)
  }
  if (result.attemptsToday) {
    console.log(`  今日尝试：${result.attemptsToday} / ${result.dailyAttemptLimit || MAX_DAILY_ATTEMPTS}`)
  }
  if (result.errorType) console.log(`  错误类型：${result.errorType}`)
}

async function main() {
  const payload = readPayload()
  const env = payload.environment || {}
  const params = payload.params || {}
  const invokeMode = String(env.invoke_mode || 'manual')
  const apiBase = env.api_base || ''
  const outputJson = env.output_json || ''
  const dryRun = parseBool(params.dry_run, false)
  const businessDate = localDateKey()
  const startedAt = Date.now()

  console.log(`\n  Loomy 每日积分签到 v${VERSION}`)
  console.log('  ────────────────────────────────')
  console.log(`  业务日期：${businessDate}（本地日期）${dryRun ? '   模式：只查询不领取' : ''}`)

  let ok = false
  let finalMessage
  let notifyMessage

  try {
    const resolved = await resolveSession({
      sessionParam: params.session,
      sessionFile: params.session_file,
      dataDir: params.data_dir,
      env: process.env,
    })
    if (!resolved.token && !resolved.cookie) {
      const extra = resolved.error ? `${resolved.error}；` : ''
      ok = false
      finalMessage = `${extra}未找到 Loomy 登录凭据。可完全退出 Loomy 后自动读取本机登录，或在参数窗口粘贴登录会话 / 填写会话文件路径。`
      console.log(`  ❌ ${finalMessage}`)
      notifyMessage = `Loomy 签到失败：${finalMessage}`
    } else {
      if (resolved.notice) console.log(`  ℹ️  ${resolved.notice}`)
      console.log(`  凭据来源：${resolved.source}`)
      const result = await runLoomyClaim({ token: resolved.token, cookie: resolved.cookie, dryRun, env: process.env })
      ok = result.ok
      printResult(result)
      finalMessage = result.message
      if (result.status === 'claimed' || result.status === 'already_claimed_today') {
        notifyMessage = `Loomy ${result.message} 今日额度 ${formatNumber(result.dailyBefore)} → ${formatNumber(result.dailyAfter)}`
      } else {
        notifyMessage = `Loomy ${result.message}`
      }
    }
  } catch (error) {
    ok = false
    finalMessage = `签到失败：${(error && error.message) || String(error)}`
    notifyMessage = `Loomy ${finalMessage}`
    console.log(`  ❌ ${finalMessage}`)
  }

  const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1)
  console.log('  ────────────────────────────────')
  console.log(`  ${ok ? '完成：成功' : '完成：失败'}，耗时 ${elapsed}s`)
  if (ok) {
    console.log('  提示：该接口为 Loomy 客户端内部接口，非官方公开 API，可能随时变更；积分以官方客户端展示为准。')
  }

  if (invokeMode !== 'node') {
    await notify(apiBase, notifyMessage || `Loomy ${finalMessage}`, ok)
  }

  if (outputJson) {
    try {
      await writeFile(outputJson, JSON.stringify({ code: ok ? 0 : -1, msg: notifyMessage || `Loomy ${finalMessage}` }, null, 2), 'utf8')
    } catch (error) {
      console.log(`  ⚠  写入执行结果失败：${(error && error.message) || error}`)
      return 1
    }
  }

  if (invokeMode !== 'scheduled' && invokeMode !== 'node') {
    await waitIfInteractive(COUNTDOWN_SECONDS)
  }
  return ok ? 0 : 1
}

main().then((code) => {
  process.exitCode = code
}).catch((error) => {
  console.error('Loomy 签到出现未预期的错误：', error)
  process.exitCode = 1
})
