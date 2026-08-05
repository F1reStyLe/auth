import { createApp } from 'vue'
import { createPinia } from 'pinia'

import App from './App.vue'
import { router } from './router'
import { setupApiInterceptors } from './lib/api'
import { useAuthStore } from './stores/auth'
import './style.css'

const app = createApp(App)
const pinia = createPinia()

app.use(pinia)

const authStore = useAuthStore()
setupApiInterceptors(authStore, router)

await authStore.bootstrap()

app.use(router)
app.mount('#app')
