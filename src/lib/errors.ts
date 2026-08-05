import axios from 'axios'

export function toErrorMessage(error: unknown, fallback = 'Что-то пошло не так. Попробуйте еще раз.') {
  if (axios.isAxiosError<{ error?: string }>(error)) {
    return error.response?.data?.error || fallback
  }

  if (error instanceof Error && error.message) {
    return error.message
  }

  return fallback
}
