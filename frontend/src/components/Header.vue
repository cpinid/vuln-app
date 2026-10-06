<template>
  <header class="header">
    <div class="header-title">{{ currentRouteName }}</div>
    
    <div class="header-user" ref="userDropdownRef">
      <div class="user-info">
        <span class="user-greeting">Hola,</span>
        <span class="user-name">{{ username }}</span>
      </div>

      <!-- Contenedor del avatar con toggle del menú -->
      <div class="avatar-wrapper">
        <button 
          type="button"
          class="avatar-btn" 
          :class="{ 'is-active': isDropdownOpen }"
          @click="toggleDropdown"
          aria-haspopup="true"
          :aria-expanded="isDropdownOpen"
          aria-label="Menú de perfil"
        >
          <div class="avatar">
            <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
              <circle cx="12" cy="7" r="4"></circle>
            </svg>
          </div>
        </button>

        <!-- Dropdown flotante -->
        <transition name="dropdown-fade">
          <div v-if="isDropdownOpen" class="dropdown-menu">
            <div class="dropdown-header">
              <span class="dropdown-user">{{ username }}</span>
              <span class="dropdown-sub">Cuenta activa</span>
            </div>
            
            <div class="dropdown-divider"></div>

            <button class="dropdown-item" @click="goToEditProfile">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path>
                <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path>
              </svg>
              Editar perfil
            </button>
          </div>
        </transition>
      </div>
    </div>
  </header>
</template>

<script setup>
import { computed, ref, watch, onMounted, onBeforeUnmount } from 'vue'
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()

const username = ref(localStorage.getItem('username') || 'Usuario')
const isDropdownOpen = ref(false)
const userDropdownRef = ref(null)

watch(() => route.path, () => {
  username.value = localStorage.getItem('username') || 'Usuario'
  isDropdownOpen.value = false // Cierra el menú al cambiar de ruta
})

const currentRouteName = computed(() => {
  switch(route.name) {
    case 'Dashboard': return 'Vulnerabilidades Wazuh'
    case 'Timeline': return 'Linea de tiempo'
    case 'ConfigUser': return 'Gestión de Usuarios'
    case 'ConfigWazuh': return 'Configuración de Wazuh'
    case 'ChangePassword': return 'Seguridad de Cuenta'
    case 'Profile': return 'Perfil de Usuario'
    case 'NotFound': return 'Página no encontrada'
    default: return ''
  }
})

const toggleDropdown = () => {
  isDropdownOpen.value = !isDropdownOpen.value
}

const goToEditProfile = () => {
  isDropdownOpen.value = false
  // Ajusta la ruta a la que hayas configurado en tu router
  router.push('/profile')
}

// Cerrar el dropdown al hacer clic fuera
const handleClickOutside = (event) => {
  if (userDropdownRef.value && !userDropdownRef.value.contains(event.target)) {
    isDropdownOpen.value = false
  }
}

onMounted(() => {
  document.addEventListener('click', handleClickOutside)
})

onBeforeUnmount(() => {
  document.removeEventListener('click', handleClickOutside)
})
</script>

<style scoped>
.header {
  height: 80px;
  min-height: 80px;
  background-color: var(--bg-dark);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 2rem;
  position: relative;
}

.header-title {
  font-size: 1.25rem;
  font-weight: 600;
  color: var(--text-main);
}

.header-user {
  display: flex;
  align-items: center;
  gap: 1rem;
  position: relative;
}

.user-info {
  display: flex;
  flex-direction: column;
  text-align: right;
}

.user-greeting {
  font-size: 0.75rem;
  color: var(--text-muted);
}

.user-name {
  font-size: 0.9rem;
  font-weight: 600;
  color: var(--text-main);
}

/* Avatar button */
.avatar-wrapper {
  position: relative;
}

.avatar-btn {
  background: transparent;
  border: none;
  padding: 0;
  cursor: pointer;
  outline: none;
  display: flex;
  align-items: center;
  border-radius: 50%;
}

.avatar {
  width: 40px;
  height: 40px;
  border-radius: 50%;
  background-color: var(--bg-hover);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--text-muted);
  border: 1px solid var(--border);
  transition: var(--transition, all 0.2s ease);
}

.avatar-btn:hover .avatar,
.avatar-btn.is-active .avatar {
  color: var(--primary);
  border-color: var(--primary);
  box-shadow: 0 0 8px var(--primary-glow, rgba(135, 197, 62, 0.2));
}

/* Dropdown Menu */
.dropdown-menu {
  position: absolute;
  top: calc(100% + 12px);
  right: 0;
  width: 180px;
  background-color: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.5rem 0;
  box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
  z-index: 50;
}

.dropdown-header {
  padding: 0.5rem 1rem;
  display: flex;
  flex-direction: column;
}

.dropdown-user {
  font-size: 0.85rem;
  font-weight: 600;
  color: var(--text-main);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.dropdown-sub {
  font-size: 0.7rem;
  color: var(--text-muted);
}

.dropdown-divider {
  height: 1px;
  background-color: var(--border);
  margin: 0.4rem 0;
}

.dropdown-item {
  width: 100%;
  padding: 0.6rem 1rem;
  display: flex;
  align-items: center;
  gap: 0.65rem;
  background: transparent;
  border: none;
  color: var(--text-muted);
  font-size: 0.85rem;
  font-weight: 500;
  font-family: inherit;
  cursor: pointer;
  transition: var(--transition, all 0.15s ease);
  text-align: left;
}

.dropdown-item:hover {
  background-color: rgba(135, 197, 62, 0.1);
  color: var(--primary);
}

.dropdown-item svg {
  color: inherit;
}

/* Animación de entrada / salida */
.dropdown-fade-enter-active,
.dropdown-fade-leave-active {
  transition: opacity 0.15s ease, transform 0.15s ease;
}

.dropdown-fade-enter-from,
.dropdown-fade-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}
</style>