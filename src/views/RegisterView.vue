<template>
  <AuthShell title="Создание нового аккаунта" description="Регистрация опирается на реальный backend-контракт: username, email, password. После создания аккаунта пользователь переходит ко входу, а подтверждение email доступно отдельным flow.">
    <form class="stack" @submit.prevent="onSubmit">
      <FormField v-model="username" label="Username" placeholder="step.user" :error="errors.username" />
      <FormField v-model="email" label="Email" placeholder="user@example.com" autocomplete="email" :error="errors.email" />
      <FormField
        v-model="password"
        label="Пароль"
        type="password"
        autocomplete="new-password"
        :hint="passwordHint"
        :error="errors.password"
      />
      <StatusMessage :message="successMessage" tone="success" />
      <StatusMessage :message="errorMessage" tone="danger" />
      <button class="primary" :disabled="authStore.busy" type="submit">
        {{ authStore.busy ? 'Создаем...' : 'Создать аккаунт' }}
      </button>
      <RouterLink class="muted-link" to="/login">Уже есть аккаунт? Войти</RouterLink>
    </form>
  </AuthShell>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { z } from 'zod'

import AuthShell from '../components/AuthShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const router = useRouter()

const username = ref('')
const email = ref('')
const password = ref('')
const errorMessage = ref('')
const successMessage = ref('')
const errors = ref<Record<string, string>>({})
const passwordHint = import.meta.env.PROD
  ? 'Минимум 12 символов, с заглавной буквой, цифрой и спецсимволом.'
  : 'В dev достаточно любого непустого пароля.'
const passwordSchema = import.meta.env.PROD
  ? z
      .string()
      .min(12, 'Пароль должен содержать минимум 12 символов.')
      .regex(/[A-Z]/, 'Добавьте хотя бы одну заглавную букву.')
      .regex(/[0-9]/, 'Добавьте хотя бы одну цифру.')
      .regex(/[^\p{L}\p{N}\s]/u, 'Добавьте хотя бы один спецсимвол.')
  : z.string().min(1, 'Укажите пароль.')

const schema = z.object({
  username: z.string().min(3, 'Username должен содержать минимум 3 символа.'),
  email: z.string().email('Введите корректный email.'),
  password: passwordSchema,
})

async function onSubmit() {
  errorMessage.value = ''
  successMessage.value = ''

  const parsed = schema.safeParse({
    username: username.value,
    email: email.value,
    password: password.value,
  })

  if (!parsed.success) {
    errors.value = Object.fromEntries(parsed.error.errors.map((item) => [item.path[0], item.message]))
    return
  }

  errors.value = {}

  try {
    await authStore.register(parsed.data)
    successMessage.value = 'Аккаунт создан. Теперь можно выполнить вход.'
    window.setTimeout(() => {
      router.push('/login')
    }, 900)
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось создать аккаунт.')
  }
}
</script>

<style scoped>
.stack {
  display: grid;
  gap: 18px;
}

.primary {
  padding: 15px 18px;
  border-radius: 18px;
  border: 0;
  color: white;
  background: linear-gradient(135deg, var(--accent), var(--accent-strong));
}

.muted-link {
  color: var(--accent-strong);
}
</style>
