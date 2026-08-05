export type UserRole = 'user' | 'moderator' | 'admin'
export type AccountStatus = 'active' | 'blocked' | 'deactivated'
export type OAuthProvider = 'google' | 'github' | 'vk'

export interface TokenResponse {
  access_token: string
  access_token_expires_at: string
  refresh_token: string
  refresh_token_expires_at: string
}

export interface UserProfile {
  user_id: number
  full_name: string
  avatar_url: string
  status: string
  timezone: string
  updated_at: string
}

export interface UserProfileResponse {
  id: number
  username: string
  email: string
  email_verified_at: string | null
  role: UserRole
  account_status: AccountStatus
  profile: UserProfile
}

export interface ErrorResponse {
  error: string
}

export interface RegisterRequest {
  username: string
  email: string
  password: string
}

export interface RegisterResponse {
  status: string
}

export interface LoginRequest {
  username?: string
  email?: string
  password: string
}

export interface RefreshTokenRequest {
  refresh_token: string
}

export interface LogoutRequest {
  refresh_token: string
}

export interface RequestEmailVerificationRequest {
  email: string
}

export interface VerifyEmailRequest {
  token: string
}

export interface RequestPasswordResetRequest {
  email: string
}

export interface ResetPasswordRequest {
  token: string
  new_password: string
}

export interface StatusResponse {
  status: string
}

export interface AcceptedResponse {
  status: string
}

export interface UpdateProfileRequest {
  full_name: string
  avatar_url: string
  status: string
  timezone: string
}

export interface UpdateUserRoleRequest {
  role: UserRole
}

export interface UpdateUserStatusRequest {
  status: AccountStatus
}

export interface OAuthStartResponse {
  provider: OAuthProvider
  authorization_url: string
  state: string
}

export interface OAuthCallbackResponse {
  user: UserProfileResponse
  tokens: TokenResponse
}
