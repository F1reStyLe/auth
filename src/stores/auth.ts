import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

import { api, rawApi } from '../lib/api'
import { readSession, writeSession } from '../lib/session'
import type {
  AcceptedResponse,
  LoginRequest,
  LogoutRequest,
  OAuthCallbackResponse,
  OAuthProvider,
  OAuthStartResponse,
  RegisterRequest,
  RegisterResponse,
  RequestEmailVerificationRequest,
  RequestPasswordResetRequest,
  ResetPasswordRequest,
  StatusResponse,
  TokenResponse,
  UpdateProfileRequest,
  UpdateUserRoleRequest,
  UpdateUserStatusRequest,
  UserProfileResponse,
  VerifyEmailRequest,
} from '../types/auth'

export const useAuthStore = defineStore('auth', () => {
  const tokens = ref<TokenResponse | null>(readSession())
  const user = ref<UserProfileResponse | null>(null)
  const initialized = ref(false)
  const busy = ref(false)

  const accessToken = computed(() => tokens.value?.access_token ?? null)
  const refreshToken = computed(() => tokens.value?.refresh_token ?? null)
  const isAuthenticated = computed(() => Boolean(tokens.value?.access_token && user.value))

  function setSession(nextTokens: TokenResponse | null) {
    tokens.value = nextTokens
    writeSession(nextTokens)
  }

  function clearSession() {
    setSession(null)
    user.value = null
  }

  async function fetchCurrentUser() {
    const { data } = await api.get<UserProfileResponse>('/api/v1/users/me')
    user.value = data
    return data
  }

  async function bootstrap() {
    if (!tokens.value) {
      initialized.value = true
      return
    }

    try {
      await fetchCurrentUser()
    } catch {
      clearSession()
    } finally {
      initialized.value = true
    }
  }

  async function login(payload: LoginRequest) {
    busy.value = true

    try {
      const { data } = await rawApi.post<TokenResponse>('/api/v1/auth/login', payload)
      setSession(data)
      await fetchCurrentUser()
      return user.value
    } finally {
      busy.value = false
    }
  }

  async function register(payload: RegisterRequest) {
    busy.value = true

    try {
      const { data } = await rawApi.post<RegisterResponse>('/api/v1/auth/register', payload)
      return data
    } finally {
      busy.value = false
    }
  }

  async function refreshTokens() {
    if (!tokens.value?.refresh_token) {
      throw new Error('Сессия истекла. Выполните вход заново.')
    }

    const { data } = await rawApi.post<TokenResponse>('/api/v1/auth/refresh', {
      refresh_token: tokens.value.refresh_token,
    })

    setSession(data)
  }

  async function logout() {
    const payload: LogoutRequest | null = tokens.value?.refresh_token
      ? { refresh_token: tokens.value.refresh_token }
      : null

    try {
      if (payload) {
        await rawApi.post<StatusResponse>('/api/v1/auth/logout', payload)
      }
    } finally {
      clearSession()
    }
  }

  async function requestPasswordReset(payload: RequestPasswordResetRequest) {
    const { data } = await rawApi.post<AcceptedResponse>('/api/v1/auth/password-reset/request', payload)
    return data
  }

  async function resetPassword(payload: ResetPasswordRequest) {
    const { data } = await rawApi.post<StatusResponse>('/api/v1/auth/password-reset/confirm', payload)
    return data
  }

  async function requestEmailVerification(payload: RequestEmailVerificationRequest) {
    const { data } = await rawApi.post<AcceptedResponse>('/api/v1/auth/verify-email/request', payload)
    return data
  }

  async function verifyEmail(payload: VerifyEmailRequest) {
    const { data } = await rawApi.post<StatusResponse>('/api/v1/auth/verify-email/confirm', payload)
    return data
  }

  async function updateProfile(payload: UpdateProfileRequest) {
    const { data } = await api.put<UserProfileResponse>('/api/v1/users/me/profile', payload)
    user.value = data
    return data
  }

  async function startOAuth(provider: OAuthProvider) {
    const { data } = await rawApi.get<OAuthStartResponse>(`/api/v1/auth/oauth/${provider}/start`)
    return data
  }

  async function completeOAuth(provider: OAuthProvider, code: string, state: string) {
    const { data } = await rawApi.get<OAuthCallbackResponse>(`/api/v1/auth/oauth/${provider}/callback`, {
      params: { code, state },
    })

    setSession(data.tokens)
    user.value = data.user
    return data
  }

  async function updateUserStatus(userID: number, payload: UpdateUserStatusRequest) {
    const { data } = await api.patch<StatusResponse>(`/api/v1/admin/users/${userID}/status`, payload)
    return data
  }

  async function updateUserRole(userID: number, payload: UpdateUserRoleRequest) {
    const { data } = await api.patch<StatusResponse>(`/api/v1/admin/users/${userID}/role`, payload)
    return data
  }

  function hasAnyRole(roles: string[]) {
    return Boolean(user.value && roles.includes(user.value.role))
  }

  return {
    user,
    tokens,
    accessToken,
    refreshToken,
    busy,
    initialized,
    isAuthenticated,
    bootstrap,
    login,
    register,
    logout,
    refreshTokens,
    fetchCurrentUser,
    clearSession,
    requestPasswordReset,
    resetPassword,
    requestEmailVerification,
    verifyEmail,
    updateProfile,
    startOAuth,
    completeOAuth,
    updateUserStatus,
    updateUserRole,
    hasAnyRole,
    setSession,
  }
})

export type AuthStore = ReturnType<typeof useAuthStore>
