<template>
  <AuthShell title="Восстановление пароля" description="Экран использует `/api/v1/auth/password-reset/request`. Backend отвечает `202 accepted`, поэтому UI не раскрывает внутреннюю логику и показывает мягкое подтверждение действия.">
    <form class="stack" @submit.prevent="onSubmit">
      <FormField v-model="email" label="Email" placeholder="user@example.com" autocomplete="email" :error="errors.email" />
      <StatusMessage :message="successMessage" tone="success" />
      <StatusMessage :message="errorMessage" tone="danger" />
      <button class="primary" type="submit">Отправить письмо</button>
      <RouterLink class="muted-link" to="/login">Вернуться ко входу</RouterLink>
    </form>
  </AuthShell>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink } from 'vue-router'
import { z } from 'zod'

import AuthShell from '../components/AuthShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const email = ref('')
const successMessage = ref('')
const errorMessage = ref('')
const errors = ref<Record<string, string>>({})

async function onSubmit() {
  successMessage.value = ''
  errorMessage.value = ''
  const parsed = z.string().email('Введите корректный email.').safeParse(email.value)

  if (!parsed.success) {
    errors.value = { email: parsed.error.errors[0]?.message ?? 'Введите корректный email.' }
    return
  }

  errors.value = {}

  try {
    await authStore.requestPasswordReset({ email: parsed.data })
    successMessage.value = 'Если аккаунт существует, письмо для сброса уже отправлено.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось отправить письмо для сброса.')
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
