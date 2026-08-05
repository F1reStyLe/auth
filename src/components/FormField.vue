<template>
  <label class="field">
    <span>{{ label }}</span>
    <div class="field__control">
      <input
        :value="modelValue"
        :type="inputType"
        :placeholder="placeholder"
        :autocomplete="autocomplete"
        @input="$emit('update:modelValue', ($event.target as HTMLInputElement).value)"
      />
      <button
        v-if="type === 'password'"
        class="field__toggle"
        type="button"
        :aria-label="showPassword ? 'Скрыть пароль' : 'Показать пароль'"
        @click="showPassword = !showPassword"
      >
        {{ showPassword ? '🙈' : '👁' }}
      </button>
    </div>
    <small v-if="hint">{{ hint }}</small>
    <strong v-if="error">{{ error }}</strong>
  </label>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'

defineEmits<{
  'update:modelValue': [value: string]
}>()

const props = withDefaults(
  defineProps<{
    modelValue: string
    label: string
    placeholder?: string
    type?: string
    autocomplete?: string
    error?: string
    hint?: string
  }>(),
  {
    type: 'text',
    placeholder: '',
    autocomplete: 'off',
    error: '',
    hint: '',
  },
)

const showPassword = ref(false)

const inputType = computed(() => {
  if (props.type === 'password' && showPassword.value) {
    return 'text'
  }

  return props.type
})
</script>

<style scoped>
.field {
  display: grid;
  gap: 8px;
}

.field__control {
  position: relative;
}

span {
  font-size: 0.92rem;
}

input {
  width: 100%;
  padding: 14px 16px;
  padding-right: 52px;
  border-radius: 18px;
  border: 1px solid rgba(25, 50, 74, 0.12);
  background: rgba(255, 255, 255, 0.95);
  color: var(--text);
  outline: none;
}

input:focus {
  border-color: rgba(43, 141, 191, 0.4);
  box-shadow: 0 0 0 4px rgba(43, 141, 191, 0.1);
}

.field__toggle {
  position: absolute;
  top: 50%;
  right: 10px;
  transform: translateY(-50%);
  border: 0;
  background: transparent;
  cursor: pointer;
  font-size: 1rem;
}

small {
  color: var(--muted);
}

strong {
  color: var(--danger);
  font-size: 0.85rem;
}
</style>
