<template>
  <AuthShell title="Сервис авторизации">
    <form class="stack" @submit.prevent="onSubmit">
      <div class="tabs">
        <button class="tabs__active" type="button">Email / Username</button>
      </div>

      <FormField
        v-model="identifier"
        label="Email или username"
        placeholder="user@example.com или step.user"
        autocomplete="username"
        :error="errors.identifier"
      />
      <FormField
        v-model="password"
        label="Пароль"
        type="password"
        autocomplete="current-password"
        :error="errors.password"
      />

      <StatusMessage :message="errorMessage" tone="danger" />

      <button class="primary" :disabled="authStore.busy" type="submit">
        {{ authStore.busy ? 'Входим...' : 'Войти' }}
      </button>

      <div class="links">
        <RouterLink to="/register">Создать аккаунт</RouterLink>
        <RouterLink to="/forgot-password">Забыли пароль?</RouterLink>
      </div>
    </form>
  </AuthShell>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { z } from 'zod'

import AuthShell from '../components/AuthShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'
import type { OAuthProvider } from '../types/auth'

const authStore = useAuthStore()
const router = useRouter()
const route = useRoute()

const identifier = ref('')
const password = ref('')
const errorMessage = ref('')
const errors = ref<Record<string, string>>({})
const providers: OAuthProvider[] = ['google', 'github', 'vk']
const passwordSchema = import.meta.env.PROD
  ? z.string().min(12, 'Пароль должен содержать минимум 12 символов.')
  : z.string().min(1, 'Укажите пароль.')

const schema = z.object({
  identifier: z.string().min(1, 'Укажите email или username.'),
  password: passwordSchema,
})

async function onSubmit() {
  errorMessage.value = ''
  const parsed = schema.safeParse({ identifier: identifier.value, password: password.value })

  if (!parsed.success) {
    errors.value = Object.fromEntries(parsed.error.errors.map((item) => [item.path[0], item.message]))
    return
  }

  errors.value = {}

  try {
    const payload = identifier.value.includes('@')
      ? { email: identifier.value, password: password.value }
      : { username: identifier.value, password: password.value }

    await authStore.login(payload)
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/profile'
    await router.push(redirect)
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось войти. Проверьте данные и попробуйте снова.')
  }
}

async function loginWithOAuth(provider: OAuthProvider) {
  errorMessage.value = ''

  try {
    const response = await authStore.startOAuth(provider)
    window.location.href = response.authorization_url
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось запустить OAuth-вход.')
  }
}
</script>

<style scoped>
.stack {
  display: grid;
  gap: 18px;
}

.tabs,
.links,
.oauth__grid {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}

.tabs button,
.oauth__grid button {
  padding: 10px 14px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: rgba(255, 255, 255, 0.9);
}

.tabs__active {
  color: var(--accent-strong);
  background: rgba(43, 141, 191, 0.12) !important;
}

.primary {
  padding: 15px 18px;
  border: 0;
  border-radius: 18px;
  color: white;
  background: linear-gradient(135deg, var(--accent), var(--accent-strong));
}

.links {
  justify-content: space-between;
}

.links a {
  color: var(--accent-strong);
}

.oauth {
  display: grid;
  gap: 10px;
  padding-top: 10px;
}
</style>
