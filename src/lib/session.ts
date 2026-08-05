import type { TokenResponse } from '../types/auth'

const STORAGE_KEY = 'auth-vue/session'

export interface StoredSession extends TokenResponse {}

export function readSession(): StoredSession | null {
  const raw = localStorage.getItem(STORAGE_KEY)

  if (!raw) {
    return null
  }

  try {
    return JSON.parse(raw) as StoredSession
  } catch {
    localStorage.removeItem(STORAGE_KEY)
    return null
  }
}

export function writeSession(session: StoredSession | null) {
  if (!session) {
    localStorage.removeItem(STORAGE_KEY)
    return
  }

  localStorage.setItem(STORAGE_KEY, JSON.stringify(session))
}
