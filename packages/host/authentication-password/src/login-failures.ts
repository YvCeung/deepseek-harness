/**
 * Per-source brute-force throttling for the login form. The window is fixed in
 * this package: it is a security invariant of the gate, not a deployment choice,
 * so it cannot be widened from configuration.
 * @module @deepseek-ai/dsh-host-authentication-password/login-failures
 */

/** Failed attempts one source may make inside one window. */
export const MAX_FAILURES = 10
/** Length of one attempt window in milliseconds. */
export const FAILURE_WINDOW_MS = 5 * 60 * 1000

interface Window {
  failures: number
  resetAt: number
}

/** Failed attempts keyed by request source. */
export class LoginFailures {
  private readonly windows = new Map<string, Window>()

  /**
   * Whether this source must wait before another attempt is verified.
   * @param source - request source address; empty when the socket reports none.
   * @param now - current Unix epoch milliseconds.
   * @returns whole seconds to wait, or `undefined` while an attempt is allowed.
   */
  refuse(source: string, now: number): number | undefined {
    const window = this.windows.get(source)
    if (window === undefined) return undefined
    if (now >= window.resetAt) {
      this.windows.delete(source)
      return undefined
    }
    return window.failures >= MAX_FAILURES ? Math.ceil((window.resetAt - now) / 1000) : undefined
  }

  /**
   * Record one refused attempt, starting a window when none is open.
   * @param source - request source address.
   * @param now - current Unix epoch milliseconds.
   */
  fail(source: string, now: number): void {
    const window = this.windows.get(source)
    if (window === undefined || now >= window.resetAt) {
      this.windows.set(source, { failures: 1, resetAt: now + FAILURE_WINDOW_MS })
      return
    }
    window.failures += 1
  }

  /**
   * Forget the failures of one source, after it authenticated.
   * @param source - request source address.
   */
  clear(source: string): void {
    this.windows.delete(source)
  }

  /**
   * Drop expired windows so an attacker cannot grow the table without bound.
   * @param now - current Unix epoch milliseconds.
   */
  sweep(now: number): void {
    for (const [source, window] of this.windows) {
      if (now >= window.resetAt) this.windows.delete(source)
    }
  }
}
