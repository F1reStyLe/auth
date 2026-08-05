<template>
  <AuthShell title="Завершаем OAuth-вход" description="Получаем `code` и `state` из callback URL, обмениваем их на JWT-пару и профиль пользователя, затем переводим пользователя в защищенную зону.">
    <div class="stack">
      <StatusMessage :message="statusMessage" tone="muted" />
      <StatusMessage :message="errorMessage" tone="danger" />
    </div>
  </AuthShell>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import AuthShell from '../components/AuthShell.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'
import type { OAuthProvider } from '../types/auth'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()

const statusMessage = ref('Подключаем провайдера...')
const errorMessage = ref('')

onMounted(async () => {
  const provider = route.params.provider as OAuthProvider | undefined
  const code = typeof route.query.code === 'string' ? route.query.code : ''
  const state = typeof route.query.state === 'string' ? route.query.state : ''

  if (!provider || !code || !state) {
    errorMessage.value = 'В callback отсутствуют обязательные параметры OAuth.'
    return
  }

  try {
    await authStore.completeOAuth(provider, code, state)
    statusMessage.value = 'Вход выполнен. Перенаправляем в профиль...'
    await router.replace('/profile')
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'OAuth-вход завершился ошибкой.')
  }
})
</script>

<style scoped>
.stack {
  display: grid;
  gap: 18px;
}
</style>
