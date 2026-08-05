import axios from 'axios'
import type { Router } from 'vue-router'

import type { AuthStore } from '../stores/auth'

const baseURL = import.meta.env.VITE_API_BASE_URL || '/'

export const api = axios.create({
  baseURL,
  headers: {
    'Content-Type': 'application/json',
  },
})

export const rawApi = axios.create({
  baseURL,
  headers: {
    'Content-Type': 'application/json',
  },
})

let refreshPromise: Promise<void> | null = null

function canRetry(url?: string) {
  if (!url) {
    return false
  }

  return !['/api/v1/auth/login', '/api/v1/auth/refresh'].some((path) => url.includes(path))
}

export function setupApiInterceptors(authStore: AuthStore, router: Router) {
  api.interceptors.request.use((config) => {
    if (authStore.accessToken) {
      config.headers.Authorization = `Bearer ${authStore.accessToken}`
    }

    return config
  })

  api.interceptors.response.use(
    (response) => response,
    async (error) => {
      const originalRequest = error.config

      if (
        error.response?.status !== 401 ||
        !authStore.refreshToken ||
        originalRequest?._retry ||
        !canRetry(originalRequest?.url)
      ) {
        return Promise.reject(error)
      }

      originalRequest._retry = true

      try {
        if (!refreshPromise) {
          refreshPromise = authStore.refreshTokens().finally(() => {
            refreshPromise = null
          })
        }

        await refreshPromise
        originalRequest.headers.Authorization = `Bearer ${authStore.accessToken}`
        return api(originalRequest)
      } catch (refreshError) {
        authStore.clearSession()
        if (router.currentRoute.value.meta.requiresAuth) {
          await router.push({ name: 'login' })
        }
        return Promise.reject(refreshError)
      }
    },
  )
}
