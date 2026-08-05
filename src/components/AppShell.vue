<template>
  <main class="app-shell">
    <header class="app-shell__header">
      <div>
        <span class="app-shell__eyebrow">Protected Area</span>
        <h1>{{ title }}</h1>
      </div>

      <nav class="app-shell__nav">
        <RouterLink to="/profile">Profile</RouterLink>
        <RouterLink v-if="role !== 'user'" to="/moderation">Moderation</RouterLink>
        <RouterLink v-if="role === 'admin'" to="/admin">Admin</RouterLink>
        <button type="button" @click="$emit('logout')">Выйти</button>
      </nav>
    </header>

    <section class="app-shell__content">
      <slot />
    </section>
  </main>
</template>

<script setup lang="ts">
import { RouterLink } from 'vue-router'

defineProps<{
  title: string
  role?: string
}>()

defineEmits<{
  logout: []
}>()
</script>

<style scoped>
.app-shell {
  min-height: 100vh;
  padding: 24px;
}

.app-shell__header,
.app-shell__content {
  max-width: 1180px;
  margin: 0 auto;
}

.app-shell__header {
  display: flex;
  justify-content: space-between;
  gap: 20px;
  align-items: center;
  padding: 20px 0 28px;
}

.app-shell__eyebrow {
  color: var(--accent);
  text-transform: uppercase;
  letter-spacing: 0.18em;
  font-size: 0.72rem;
}

h1 {
  margin: 8px 0 0;
  font-size: clamp(2rem, 4vw, 3.2rem);
}

.app-shell__nav {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.app-shell__nav a,
.app-shell__nav button {
  padding: 10px 16px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-strong);
  color: var(--text);
}

.app-shell__nav .router-link-active {
  background: rgba(43, 141, 191, 0.12);
  color: var(--accent-strong);
}

.app-shell__content {
  border: 1px solid var(--border);
  border-radius: 30px;
  padding: 28px;
  background: var(--surface);
  backdrop-filter: blur(18px);
  box-shadow: var(--shadow);
}

@media (max-width: 768px) {
  .app-shell {
    padding: 14px;
  }

  .app-shell__header {
    flex-direction: column;
    align-items: flex-start;
  }

  .app-shell__content {
    padding: 18px;
    border-radius: 24px;
  }
}
</style>
