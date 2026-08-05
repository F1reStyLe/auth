import { createRouter, createWebHistory } from 'vue-router'

import { useAuthStore } from '../stores/auth'
import LoginView from '../views/LoginView.vue'
import RegisterView from '../views/RegisterView.vue'
import ForgotPasswordView from '../views/ForgotPasswordView.vue'
import ResetPasswordView from '../views/ResetPasswordView.vue'
import VerifyEmailView from '../views/VerifyEmailView.vue'
import ProfileView from '../views/ProfileView.vue'
import AdminToolsView from '../views/AdminToolsView.vue'
import OAuthCallbackView from '../views/OAuthCallbackView.vue'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: '/',
      redirect: { name: 'profile' },
    },
    {
      path: '/login',
      name: 'login',
      component: LoginView,
      meta: { guestOnly: true },
    },
    {
      path: '/register',
      name: 'register',
      component: RegisterView,
      meta: { guestOnly: true },
    },
    {
      path: '/forgot-password',
      name: 'forgot-password',
      component: ForgotPasswordView,
      meta: { guestOnly: true },
    },
    {
      path: '/reset-password',
      name: 'reset-password',
      component: ResetPasswordView,
      meta: { guestOnly: true },
    },
    {
      path: '/verify-email',
      name: 'verify-email',
      component: VerifyEmailView,
    },
    {
      path: '/oauth/:provider/callback',
      name: 'oauth-callback',
      component: OAuthCallbackView,
    },
    {
      path: '/profile',
      name: 'profile',
      component: ProfileView,
      meta: { requiresAuth: true, roles: ['user', 'moderator', 'admin'] },
    },
    {
      path: '/moderation',
      name: 'moderation',
      component: AdminToolsView,
      meta: { requiresAuth: true, roles: ['moderator', 'admin'] },
    },
    {
      path: '/admin',
      name: 'admin',
      component: AdminToolsView,
      meta: { requiresAuth: true, roles: ['admin'] },
    },
  ],
})

router.beforeEach(async (to) => {
  const authStore = useAuthStore()

  if (!authStore.initialized) {
    await authStore.bootstrap()
  }

  if (to.meta.guestOnly && authStore.isAuthenticated) {
    return { name: 'profile' }
  }

  if (to.meta.requiresAuth && !authStore.isAuthenticated) {
    return { name: 'login', query: { redirect: to.fullPath } }
  }

  const requiredRoles = to.meta.roles as string[] | undefined

  if (requiredRoles?.length && !authStore.hasAnyRole(requiredRoles)) {
    return { name: 'profile' }
  }

  return true
})
