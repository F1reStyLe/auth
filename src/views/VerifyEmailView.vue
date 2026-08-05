<template>
  <AuthShell title="Подтверждение email" description="Отдельный экран для подтверждения адреса и повторной отправки письма. Он работает и для гостя, и для уже залогиненного пользователя.">
    <div class="stack">
      <form class="stack" @submit.prevent="confirmEmail">
        <FormField v-model="token" label="Verification token" :error="errors.token" />
        <button class="primary" type="submit">Подтвердить email</button>
      </form>

      <form class="stack" @submit.prevent="requestEmail">
        <FormField v-model="email" label="Email для повторной отправки" :error="errors.email" />
        <button class="secondary" type="submit">Отправить письмо повторно</button>
      </form>

      <StatusMessage :message="successMessage" tone="success" />
      <StatusMessage :message="errorMessage" tone="danger" />
    </div>
  </AuthShell>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRoute } from 'vue-router'
import { z } from 'zod'

import AuthShell from '../components/AuthShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const route = useRoute()

const token = ref(typeof route.query.token === 'string' ? route.query.token : '')
const email = ref(authStore.user?.email ?? '')
const successMessage = ref('')
const errorMessage = ref('')
const errors = ref<Record<string, string>>({})

async function confirmEmail() {
  successMessage.value = ''
  errorMessage.value = ''
  const parsed = z.string().min(1, 'Укажите verification token.').safeParse(token.value)

  if (!parsed.success) {
    errors.value = { token: parsed.error.errors[0]?.message ?? 'Укажите verification token.' }
    return
  }

  errors.value = {}

  try {
    await authStore.verifyEmail({ token: parsed.data })
    successMessage.value = 'Email подтвержден.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось подтвердить email.')
  }
}

async function requestEmail() {
  successMessage.value = ''
  errorMessage.value = ''
  const parsed = z.string().email('Введите корректный email.').safeParse(email.value)

  if (!parsed.success) {
    errors.value = { email: parsed.error.errors[0]?.message ?? 'Введите корректный email.' }
    return
  }

  errors.value = {}

  try {
    await authStore.requestEmailVerification({ email: parsed.data })
    successMessage.value = 'Письмо подтверждения отправлено.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось отправить письмо подтверждения.')
  }
}
</script>

<style scoped>
.stack {
  display: grid;
  gap: 18px;
}

.primary,
.secondary {
  padding: 15px 18px;
  border-radius: 18px;
  border: 0;
}

.primary {
  color: white;
  background: linear-gradient(135deg, var(--accent), var(--accent-strong));
}

.secondary {
  color: var(--accent-strong);
  background: rgba(43, 141, 191, 0.12);
}
</style>
