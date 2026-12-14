/** Localized, script-free account administration documents. */
import type { AccountSummary } from './account-store.ts'
import { escapeHtml } from './login-page.ts'

const en = {
  title: 'User management', subtitle: 'Manage access to this shared DeepSeek Harness.',
  workspace: 'Back to workspace', logout: 'Sign out', signin: 'Sign in',
  create: 'Create user', username: 'Username', password: 'Password', confirm: 'Confirm password',
  hint: 'Use 8–1024 characters.',
  scope: 'New accounts are ordinary users. They share this workspace and its tools, but cannot use this administration page.',
  accounts: 'Accounts', role: 'Role', admin: 'Administrator', user: 'Ordinary user',
  previous: 'Previous', next: 'Next', refresh: 'Reload user management',
  invalid: 'Enter a username of 1–128 characters and matching passwords of 8–1024 characters.',
  duplicate: 'That username already exists. Choose another username.',
  created: 'User created. The new account can sign in now.',
  forbidden: 'Only administrators can manage users.',
  expired: 'This form is no longer valid. Reload user management and try again.',
  unavailable: 'The service is restarting. Reload this page after it starts.',
  failed: 'The operation could not finish. Reload the account list before trying again.',
} as const
const zh: Record<keyof typeof en, string> = {
  title: '用户管理', subtitle: '管理这个共享 DeepSeek Harness 的访问账号',
  workspace: '返回工作区', logout: '退出登录', signin: '登录',
  create: '创建用户', username: '用户名', password: '密码', confirm: '确认密码',
  hint: '请输入 8–1024 个字符',
  scope: '新账号为普通用户，共享现有工作区和工具，但无法使用此账号管理页面',
  accounts: '账号列表', role: '角色', admin: '管理员', user: '普通用户',
  previous: '上一页', next: '下一页', refresh: '重新打开用户管理',
  invalid: '用户名应为 1–128 个字符，两次密码须一致且为 8–1024 个字符',
  duplicate: '该用户名已存在，请使用其他用户名',
  created: '用户创建成功，新账号现在可以登录',
  forbidden: '只有管理员可以管理用户',
  expired: '表单已失效，请重新打开用户管理后再试',
  unavailable: '服务正在重启，请在启动后刷新页面',
  failed: '操作未能完成，请刷新账号列表确认结果后再试',
}

/** Localized operation feedback; no database or credential details are exposed. */
export type AdminMessage = 'invalid' | 'duplicate' | 'created' | 'forbidden' | 'expired' | 'unavailable' | 'failed'
/** Public values needed to render an administration response. */
export interface AdminPageOptions {
  readonly language: string
  readonly path: string
  readonly loginPath: string
  readonly username?: string
  readonly message?: AdminMessage
  /** Omission renders an access/error page without account data or a form. */
  readonly form?: {
    readonly token: string
    readonly accounts: readonly AccountSummary[]
    readonly page: number
    readonly pages: number
    readonly total: number
  }
}

/**
 * Render an account page without scripts, external assets, passwords, or password hashes.
 * @param options - Localized feedback and authorized public account data.
 * @returns An escaped HTML document.
 */
export function renderAdminPage(options: AdminPageOptions): string {
  const language = options.language.split(',').map(part => part.trim()).find(part => /^(zh|en)\b/iu.test(part)) ?? 'en'
  const chinese = /^zh\b/iu.test(language)
  const copy = chinese ? zh : en
  const e = escapeHtml
  const form = options.form
  const notice = options.message === undefined ? '' : `<p class="notice ${options.message === 'created' ? 'success' : 'error'}" role="${options.message === 'created' ? 'status' : 'alert'}">${e(copy[options.message])}</p>`
  const content = form === undefined
    ? `<section class="card">${notice}<a href="${e(options.path)}">${e(copy.refresh)}</a> · <a href="${e(options.loginPath)}">${e(copy.signin)}</a></section>`
    : `${notice}<div class="columns"><section class="card"><h2>${e(copy.create)}</h2><p class="muted">${e(copy.scope)}</p>
<form method="post" action="${e(options.path)}">
<input type="hidden" name="csrf" value="${e(form.token)}">
<label for="username">${e(copy.username)}</label><input id="username" name="username" value="${e(options.username ?? '')}" maxlength="128" required autocomplete="off" autocapitalize="none" spellcheck="false">
<label for="password">${e(copy.password)}</label><input id="password" name="password" type="password" minlength="8" maxlength="1024" required autocomplete="new-password" aria-describedby="password-hint">
<p id="password-hint" class="muted hint">${e(copy.hint)}</p>
<label for="confirm">${e(copy.confirm)}</label><input id="confirm" name="confirm" type="password" minlength="8" maxlength="1024" required autocomplete="new-password">
<button type="submit">${e(copy.create)}</button></form></section>
<section class="card"><h2>${e(copy.accounts)} <span class="count">${String(form.total)}</span></h2>
<table><thead><tr><th scope="col">${e(copy.username)}</th><th scope="col">${e(copy.role)}</th></tr></thead><tbody>
${form.accounts.map(account => `<tr><td>${e(account.username)}</td><td><span class="badge">${e(copy[account.role])}</span></td></tr>`).join('')}
</tbody></table><nav class="pagination" aria-label="${e(copy.accounts)}">
${form.page > 1 ? `<a href="${e(options.path)}?page=${String(form.page - 1)}">${e(copy.previous)}</a>` : '<span></span>'}
<span>${String(form.page)} / ${String(form.pages)}</span>
${form.page < form.pages ? `<a href="${e(options.path)}?page=${String(form.page + 1)}">${e(copy.next)}</a>` : '<span></span>'}
</nav></section></div>`
  return `<!doctype html>
<html lang="${chinese ? 'zh-CN' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${e(copy.title)} · DeepSeek Harness</title><style>
:root{color-scheme:light dark;--fg:#111827;--muted:#626b7b;--bg:#f3f4f6;--card:#fff;--line:#d1d5db;--accent:#2563eb;--danger:#b91c1c;--success:#166534}
@media(prefers-color-scheme:dark){:root{--fg:#e5e7eb;--muted:#a0a9b8;--bg:#0b1020;--card:#151b2c;--line:#384357;--accent:#93b8ff;--danger:#fca5a5;--success:#86efac}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 24px}header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;margin-bottom:28px}header nav{display:flex;gap:20px;flex-wrap:wrap;padding-top:8px}h1,h2{font-weight:500;margin:0}h1{font-size:26px}h2{font-size:18px}p{margin:8px 0 0}.muted{color:var(--muted);font-size:13px}a{color:var(--accent);text-underline-offset:3px}
.columns{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:24px;align-items:start}.card{min-width:0;padding:24px;border:1px solid var(--line);border-radius:12px;background:var(--card)}
label{display:block;margin:20px 0 6px;font-size:13px}input{width:100%;min-width:0;border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:transparent;color:inherit;font:inherit}input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:3px}.hint{margin-top:6px}
button{margin-top:24px;min-height:44px;width:100%;border:0;border-radius:8px;padding:10px 16px;background:#2563eb;color:white;font:inherit;font-weight:500;cursor:pointer}.notice{padding:12px 16px;margin:0 0 24px;border:1px solid currentColor;border-radius:8px;overflow-wrap:anywhere}.error{color:var(--danger)}.success{color:var(--success)}
table{width:100%;border-collapse:collapse;margin-top:20px;table-layout:fixed}th,td{text-align:left;padding:12px 0;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid var(--line)}th{font-weight:500;color:var(--muted);font-size:13px}th:first-child,td:first-child{padding-right:16px;width:62%}.badge,.count{font-size:13px;color:var(--muted)}.count{margin-left:8px}.pagination{display:flex;justify-content:space-between;gap:12px;margin-top:20px;font-size:13px}
@media(hover:hover){button:hover{filter:brightness(1.1)}}@media(max-width:720px){main{padding:24px 16px}header{flex-direction:column;gap:12px}.columns{grid-template-columns:minmax(0,1fr)}.card{padding:20px}}@media(pointer:coarse){input{font-size:16px;min-height:44px}}
</style></head><body><main><header><div><h1>${e(copy.title)}</h1><p class="muted">${e(copy.subtitle)}</p></div><nav><a href="/">${e(copy.workspace)}</a><a href="/logout">${e(copy.logout)}</a></nav></header>${content}</main></body></html>`
}
