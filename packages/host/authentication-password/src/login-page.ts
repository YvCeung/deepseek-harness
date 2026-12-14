/**
 * The server-rendered login page carries no script or external asset, so a deployment behind a strict
 * Content-Security-Policy needs no exception for it.
 * @module @deepseek-ai/dsh-host-authentication-password/login-page
 */

/** Values one login page render takes. */
export interface LoginPageOptions {
  /** Path the form posts to. */
  readonly action: string
  /** Message shown above the form when the previous attempt failed. */
  readonly error?: string | undefined
  /** Path to return to after a successful login. */
  readonly next?: string | undefined
}

/**
 * Escape text for an HTML attribute or element body.
 * @param value - untrusted text.
 * @returns the text with HTML metacharacters replaced.
 */
export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

/**
 * Render the login page.
 * @param options - form target, optional failure message, and optional return path.
 * @returns a complete HTML document.
 */
export function renderLoginPage(options: LoginPageOptions): string {
  const error = options.error === undefined
    ? ''
    : `<p class="error" role="alert">${escapeHtml(options.error)}</p>`
  const next = options.next === undefined
    ? ''
    : `<input type="hidden" name="next" value="${escapeHtml(options.next)}">`
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · DeepSeek Harness</title>
<style>
  :root { color-scheme: light dark; --fg: #111827; --muted: #6b7280; --bg: #f3f4f6; --card: #ffffff; --line: #d1d5db; --accent: #2563eb; --danger: #b91c1c; }
  @media (prefers-color-scheme: dark) { :root { --fg: #e5e7eb; --muted: #9ca3af; --bg: #0b1020; --card: #151b2c; --line: #2b3550; --accent: #60a5fa; --danger: #f87171; } }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--fg); font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
  main { width: min(360px, calc(100vw - 32px)); padding: 28px; background: var(--card); border: 1px solid var(--line); border-radius: 12px; }
  h1 { margin: 0 0 4px; font-size: 18px; font-weight: 600; }
  .subtitle { margin: 0 0 20px; color: var(--muted); font-size: 13px; }
  .error { margin: 0 0 16px; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--danger) 12%, transparent); color: var(--danger); font-size: 13px; }
  label { display: block; margin: 14px 0 6px; font-size: 13px; color: var(--muted); }
  input { width: 100%; padding: 9px 11px; border: 1px solid var(--line); border-radius: 8px; background: transparent; color: inherit; font: inherit; }
  input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; border-color: var(--accent); }
  button { width: 100%; margin-top: 22px; padding: 10px 12px; border: 0; border-radius: 8px; background: var(--accent); color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
  button:hover { filter: brightness(1.05); }
</style>
</head>
<body>
<main>
  <h1>DeepSeek Harness</h1>
  <p class="subtitle">登录以继续 · Sign in to continue</p>
  ${error}
  <form method="post" action="${escapeHtml(options.action)}" autocomplete="on">
    ${next}
    <label for="username">用户名 · Username</label>
    <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
    <label for="password">密码 · Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">登录 · Sign in</button>
  </form>
</main>
</body>
</html>
`
}
