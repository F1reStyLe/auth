<template>
  <main class="shell">
    <section class="shell__intro">
      <span class="shell__eyebrow">Auth Service</span>
      <h1>{{ title }}</h1>
      <p>{{ description }}</p>
      <ul class="shell__notes">
        <li>JWT access/refresh с автоматическим обновлением токена</li>
      </ul>
    </section>

    <section class="shell__panel">
      <slot />
    </section>
  </main>
</template>

<script setup lang="ts">
defineProps<{
  title: string
  description: string
}>()
</script>

<style scoped>
.shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 1.1fr 0.9fr;
  gap: 32px;
  padding: 32px;
}

.shell__intro,
.shell__panel {
  border: 1px solid var(--border);
  border-radius: 32px;
  background: var(--surface);
  backdrop-filter: blur(18px);
  box-shadow: var(--shadow);
}

.shell__intro {
  padding: 48px;
  display: flex;
  flex-direction: column;
  justify-content: center;
}

.shell__panel {
  padding: 32px;
}

.shell__eyebrow {
  color: var(--accent);
  text-transform: uppercase;
  letter-spacing: 0.18em;
  font-size: 0.8rem;
}

h1 {
  font-size: clamp(2.4rem, 5vw, 4.8rem);
  line-height: 0.95;
  margin: 18px 0;
}

p {
  color: var(--muted);
  max-width: 32rem;
}

.shell__notes {
  margin: 32px 0 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: 12px;
}

.shell__notes li {
  padding: 16px 18px;
  border-radius: 18px;
  background: rgba(255, 255, 255, 0.54);
}

@media (max-width: 980px) {
  .shell {
    grid-template-columns: 1fr;
    padding: 18px;
  }

  .shell__intro,
  .shell__panel {
    padding: 24px;
    border-radius: 24px;
  }
}
</style>
