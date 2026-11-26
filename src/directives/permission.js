import { useAuthStore } from '@/stores/authStore'

function updateVisibility(el, binding) {
  const authStore = useAuthStore()
  const required = binding.value
  if (!required) return

  const allowed = Array.isArray(required)
    ? required.some((perm) => authStore.hasPermission(perm))
    : authStore.hasPermission(required)

  if (!allowed) {
    el.style.display = 'none'
    el.setAttribute('aria-hidden', 'true')
  } else {
    el.style.display = ''
    el.removeAttribute('aria-hidden')
  }
}

export const permissionDirective = {
  mounted(el, binding) {
    updateVisibility(el, binding)
  },
  updated(el, binding) {
    updateVisibility(el, binding)
  }
}

