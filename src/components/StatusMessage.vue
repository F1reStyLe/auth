<template>
  <p v-if="message" :class="['message', tone]">{{ message }}</p>
</template>

<script setup lang="ts">
withDefaults(
  defineProps<{
    message?: string
    tone?: 'success' | 'danger' | 'muted'
  }>(),
  {
    message: '',
    tone: 'muted',
  },
)
</script>

<style scoped>
.message {
  padding: 14px 16px;
  border-radius: 18px;
  margin: 0;
}

.success {
  color: var(--success);
  background: rgba(36, 133, 97, 0.08);
}

.danger {
  color: var(--danger);
  background: rgba(208, 75, 87, 0.08);
}

.muted {
  color: var(--muted);
  background: rgba(100, 130, 156, 0.08);
}
</style>
