<template>
  <AppShell :title="`Профиль ${authStore.user?.username ?? ''}`" :role="authStore.user?.role" @logout="logout">
    <div class="profile-grid">
      <section class="card card--hero">
        <span class="pill">{{ authStore.user?.role }}</span>
        <h2>{{ profile.full_name || authStore.user?.username }}</h2>
        <p>{{ authStore.user?.email }}</p>
        <dl>
          <div>
            <dt>Account status</dt>
            <dd>{{ authStore.user?.account_status }}</dd>
          </div>
          <div>
            <dt>Email verified</dt>
            <dd>{{ authStore.user?.email_verified_at ? 'Да' : 'Нет' }}</dd>
          </div>
        </dl>
      </section>

      <form class="card form" @submit.prevent="saveProfile">
        <h3>Данные профиля</h3>
        <FormField v-model="profile.full_name" label="Полное имя" :error="errors.full_name" />
        <FormField v-model="profile.avatar_url" label="Avatar URL" :error="errors.avatar_url" />
        <FormField v-model="profile.status" label="Статус" :error="errors.status" />
        <FormField v-model="profile.timezone" label="Timezone" :error="errors.timezone" />
        <StatusMessage :message="successMessage" tone="success" />
        <StatusMessage :message="errorMessage" tone="danger" />
        <button class="primary" type="submit">Сохранить профиль</button>
      </form>

      <section class="card card--meta">
        <h3>Сессия</h3>
        <p>Access token обновляется автоматически через `/api/v1/auth/refresh` при получении `401` от защищенных ручек.</p>
        <p>После логина пользователь попадает на этот экран, а роль определяет доступ к разделам `Moderation` и `Admin`.</p>
      </section>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { reactive, ref, watchEffect } from 'vue'
import { useRouter } from 'vue-router'
import { z } from 'zod'

import AppShell from '../components/AppShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const router = useRouter()

const profile = reactive({
  full_name: '',
  avatar_url: '',
  status: '',
  timezone: '',
})

const errors = ref<Record<string, string>>({})
const successMessage = ref('')
const errorMessage = ref('')

watchEffect(() => {
  if (authStore.user?.profile) {
    profile.full_name = authStore.user.profile.full_name
    profile.avatar_url = authStore.user.profile.avatar_url
    profile.status = authStore.user.profile.status
    profile.timezone = authStore.user.profile.timezone
  }
})

const schema = z.object({
  full_name: z.string().min(1, 'Укажите имя.'),
  avatar_url: z.string().url('Укажите корректный URL аватара.'),
  status: z.string().min(1, 'Укажите статус.'),
  timezone: z.string().min(1, 'Укажите timezone.'),
})

async function saveProfile() {
  successMessage.value = ''
  errorMessage.value = ''
  const parsed = schema.safeParse(profile)

  if (!parsed.success) {
    errors.value = Object.fromEntries(parsed.error.errors.map((item) => [item.path[0], item.message]))
    return
  }

  errors.value = {}

  try {
    await authStore.updateProfile(parsed.data)
    successMessage.value = 'Профиль сохранен.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось обновить профиль.')
  }
}

async function logout() {
  await authStore.logout()
  await router.push('/login')
}
</script>

<style scoped>
.profile-grid {
  display: grid;
  grid-template-columns: 1.2fr 1fr;
  gap: 20px;
}

.card {
  padding: 24px;
  border-radius: 24px;
  background: rgba(255, 255, 255, 0.76);
  border: 1px solid rgba(25, 50, 74, 0.08);
}

.card--hero {
  background: linear-gradient(160deg, rgba(255, 255, 255, 0.9), rgba(217, 239, 248, 0.7));
}

.card--meta {
  grid-column: 1 / -1;
}

.pill {
  display: inline-flex;
  padding: 8px 14px;
  border-radius: 999px;
  color: var(--accent-strong);
  background: rgba(43, 141, 191, 0.12);
}

h2,
h3 {
  margin-top: 0;
}

dl {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

dt {
  color: var(--muted);
}

dd {
  margin: 4px 0 0;
}

.form {
  display: grid;
  gap: 16px;
}

.primary {
  padding: 15px 18px;
  border-radius: 18px;
  border: 0;
  color: white;
  background: linear-gradient(135deg, var(--accent), var(--accent-strong));
}

@media (max-width: 980px) {
  .profile-grid {
    grid-template-columns: 1fr;
  }
}
</style>
