<template>
  <AppShell :title="pageTitle" :role="authStore.user?.role" @logout="logout">
    <div class="grid">
      <section class="card">
        <h2>Управление статусом</h2>
        <form class="form" @submit.prevent="saveStatus">
          <FormField v-model="targetUserID" label="User ID" />
          <label class="select-field">
            <span>Новый статус</span>
            <select v-model="targetStatus">
              <option value="active">active</option>
              <option value="blocked">blocked</option>
              <option value="deactivated">deactivated</option>
            </select>
          </label>
          <button class="primary" type="submit">Обновить статус</button>
        </form>
      </section>

      <section v-if="authStore.user?.role === 'admin'" class="card">
        <h2>Управление ролью</h2>
        <form class="form" @submit.prevent="saveRole">
          <FormField v-model="roleUserID" label="User ID" />
          <label class="select-field">
            <span>Новая роль</span>
            <select v-model="targetRole">
              <option value="user">user</option>
              <option value="moderator">moderator</option>
              <option value="admin">admin</option>
            </select>
          </label>
          <button class="primary" type="submit">Обновить роль</button>
        </form>
      </section>

      <section class="card card--wide">
        <h2>Что найдено в контракте</h2>
        <p>Есть `PATCH /api/v1/admin/users/{userID}/status` и `PATCH /api/v1/admin/users/{userID}/role`.</p>
        <p>В текущем Swagger нет списка пользователей и нет phone-auth, поэтому admin UI сознательно сделан как операционный инструмент по `userID`.</p>
        <StatusMessage :message="successMessage" tone="success" />
        <StatusMessage :message="errorMessage" tone="danger" />
      </section>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'

import AppShell from '../components/AppShell.vue'
import FormField from '../components/FormField.vue'
import StatusMessage from '../components/StatusMessage.vue'
import { toErrorMessage } from '../lib/errors'
import { useAuthStore } from '../stores/auth'
import type { AccountStatus, UserRole } from '../types/auth'

const authStore = useAuthStore()
const router = useRouter()

const targetUserID = ref('')
const roleUserID = ref('')
const targetStatus = ref<AccountStatus>('active')
const targetRole = ref<UserRole>('user')
const successMessage = ref('')
const errorMessage = ref('')

const pageTitle = computed(() => (authStore.user?.role === 'admin' ? 'Admin tools' : 'Moderation tools'))

async function saveStatus() {
  successMessage.value = ''
  errorMessage.value = ''

  try {
    await authStore.updateUserStatus(Number(targetUserID.value), { status: targetStatus.value })
    successMessage.value = 'Статус пользователя обновлен.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось обновить статус пользователя.')
  }
}

async function saveRole() {
  successMessage.value = ''
  errorMessage.value = ''

  try {
    await authStore.updateUserRole(Number(roleUserID.value), { role: targetRole.value })
    successMessage.value = 'Роль пользователя обновлена.'
  } catch (error) {
    errorMessage.value = toErrorMessage(error, 'Не удалось обновить роль пользователя.')
  }
}

async function logout() {
  await authStore.logout()
  await router.push('/login')
}
</script>

<style scoped>
.grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 20px;
}

.card {
  padding: 24px;
  border-radius: 24px;
  background: rgba(255, 255, 255, 0.76);
  border: 1px solid rgba(25, 50, 74, 0.08);
}

.card--wide {
  grid-column: 1 / -1;
}

.form {
  display: grid;
  gap: 16px;
}

.select-field {
  display: grid;
  gap: 8px;
}

select {
  padding: 14px 16px;
  border-radius: 18px;
  border: 1px solid rgba(25, 50, 74, 0.12);
  background: rgba(255, 255, 255, 0.95);
}

.primary {
  padding: 15px 18px;
  border-radius: 18px;
  border: 0;
  color: white;
  background: linear-gradient(135deg, var(--accent), var(--accent-strong));
}

@media (max-width: 900px) {
  .grid {
    grid-template-columns: 1fr;
  }
}
</style>
