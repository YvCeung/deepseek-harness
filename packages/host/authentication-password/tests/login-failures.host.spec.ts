/** Failed-attempt throttling: window, refusal, reset, and expiry. */
import { expect, it } from 'vitest'
import { FAILURE_WINDOW_MS, LoginFailures, MAX_FAILURES } from '../src/login-failures.ts'

it('allows attempts until the window is full, then reports the wait', () => {
  const failures = new LoginFailures()
  const now = 1_000
  for (let attempt = 0; attempt < MAX_FAILURES; attempt += 1) {
    expect(failures.refuse('10.0.0.5', now)).toBeUndefined()
    failures.fail('10.0.0.5', now)
  }
  expect(failures.refuse('10.0.0.5', now)).toBe(Math.ceil(FAILURE_WINDOW_MS / 1000))
  expect(failures.refuse('10.0.0.6', now)).toBeUndefined()
})

it('forgets a source that authenticated', () => {
  const failures = new LoginFailures()
  failures.fail('10.0.0.5', 0)
  failures.clear('10.0.0.5')
  expect(failures.refuse('10.0.0.5', 0)).toBeUndefined()
})

it('reopens the window once it expires and sweeps stale entries', () => {
  const failures = new LoginFailures()
  for (let attempt = 0; attempt < MAX_FAILURES; attempt += 1) failures.fail('10.0.0.5', 0)
  expect(failures.refuse('10.0.0.5', FAILURE_WINDOW_MS)).toBeUndefined()
  failures.fail('10.0.0.6', 0)
  failures.sweep(FAILURE_WINDOW_MS)
  expect(failures.refuse('10.0.0.6', 0)).toBeUndefined()
  failures.fail('10.0.0.7', 0)
  failures.fail('10.0.0.7', 0)
  failures.sweep(FAILURE_WINDOW_MS * 2)
  // A swept source starts over rather than inheriting its previous count.
  for (let attempt = 0; attempt < MAX_FAILURES - 1; attempt += 1) failures.fail('10.0.0.7', FAILURE_WINDOW_MS * 2)
  expect(failures.refuse('10.0.0.7', FAILURE_WINDOW_MS * 2)).toBeUndefined()
})
