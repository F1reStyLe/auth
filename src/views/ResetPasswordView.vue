<template>
  <AuthShell title="Подтверждение нового пароля" description="Токен для сброса ожидается в query-параметре `token`, но его также можно вставить вручную. Это удобно для тестирования нового сервиса на локальном окружении.">
    <form class="stack" @submit.prevent="onSubmit">
      <FormField v-model="token" label="Reset token" :error="errors.token" />
      <FormField
        v-model="newPassword"
        label="Новый пароль"
        type="password"
        :hint="passwordHint"
        :error="errors.newPassword"
      />
      <StatusMessage :message="successMessage" tone="success" />
      <StatusMessage :message="errorMessage" tone="danger" />
      <button class="primary" type="submit">Обновить пароль</button>
      <RouterLink class="muted-link" to="/login">Перейти ко входу</RouterLink>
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

const authStore = useAuthStore()
const route = useRoute()
const router = useRouter()

const token = ref(typeof route.query.token === 'string' ? route.query.token : '')
const newPassword = ref('')
const successMessage = ref('')
const errorMessage = ref('')
const errors = ref<Record<string, string>>({})
const passwordHint = import.meta.env.PROD
  ? 'Минимум 12 символов, с заглавной буквой, цифрой и спецсимволом.'
  : 'В dev достаточно любого непустого пароля.'
const passwordSchema = import.meta.env.PROD
  ? z
      .string()
      .min(12, 'Новый пароль должен содержать минимум 12 символов.')
      .regex(/[A-Z]/, 'Добавьте хотя бы одну заглавную букву.')
      .regex(/[0-9]/, 'Добавьте хотя бы одну цифру.')
      .regex(/[^\p{L}\p{N}\s]/u, 'Добавьте хотя бы один спецсимвол.')
  : z.string().min(1, 'Укажите новый пароль.')

const schema = z.object({
  token: z.string().min(1, 'Укажите reset token.'),
  newPassword: passwordSchema,
})

async function onSubmit() {
  successMessage.value = ''
  errorMessage.value = ''
  const parsed = schema.safeParse({ token: token.value, newPassword: newPassword.value })

  if (!parsed.success) {
    errors.value = Object.fromEntries(parsed.error.errors.map((item) => [item.path[0], item.message]))
    return
  }

  errors.value = {}

  try {
    await authStore.resetPassword({ token: parsed.data.token, new_password: parsed.data.newPassword })
    successMessage.value = 'Пароль обновлен. Можно входить с новыми данными.'
    window.setTimeout(() => router.push('/login'), 900)
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось обновить пароль.')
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
