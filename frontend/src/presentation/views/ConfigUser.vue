<template>
  <div class="fade-in">
    <div class="header-actions">
      <div>
        <h1 class="title">Gestión de Usuarios</h1>
        <p class="subtitle" style="margin-bottom:0">Visualiza y registra nuevos usuarios y administradores.</p>
      </div>
      <div>
        <button class="btn btn-primary" @click="openAddModal">
          <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <line x1="12" y1="5" x2="12" y2="19"></line>
            <line x1="5" y1="12" x2="19" y2="12"></line>
          </svg>
          Añadir nuevo usuario
        </button>
      </div>
    </div>

    <div class="config-grid mt-4">
      <div class="card" style="padding: 0;">
        <div class="table-wrapper">
          <div v-if="loadingUsers && !isSilentLoading" class="empty-state" style="padding: 3rem;">
            <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-bottom: 1rem;">
              <line x1="12" y1="2" x2="12" y2="6"></line>
              <line x1="12" y1="18" x2="12" y2="22"></line>
              <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line>
              <line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line>
              <line x1="2" y1="12" x2="6" y2="12"></line>
              <line x1="18" y1="12" x2="22" y2="12"></line>
              <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line>
              <line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line>
            </svg>
            <p>Cargando usuarios...</p>
          </div>

          <table v-else-if="users.length > 0" aria-label="Lista de usuarios">
            <thead>
              <tr>
                <th style="width:5%;">ID</th>
                <th style="width:30%;">Nombre de usuario</th>
                <th style="width:10%;">Rol</th>
                <th style="width:40%;">Grupos</th>
                <th style="width:20%;"></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="user in users" :key="user.id">
                <td>{{ user.id }}</td>
                <td class="font-medium text-black">{{ user.username }}</td>
                <td>
                  <span :class="['badge', user.role === 'admin' ? 'badge-primary' : 'badge-secondary']">
                    {{ translateRole(user.role) }}
                  </span>
                </td>
                <td>
                  <div v-if="usersGroups[user.id]?.length" class="user-groups-list">
                    <span v-for="groupId in usersGroups[user.id]" :key="groupId" class="group-tag">
                      <span class="group-tag-connection">{{ allGroups[groupId]?.connection }}</span>
                      <span class="group-tag-separator">/</span>
                      <span class="group-tag-name">{{ allGroups[groupId]?.name }}</span>
                      <span class="group-agent-count" :title="`${allGroups[groupId]?.agent_count ?? 0} agentes`">{{ allGroups[groupId]?.agent_count ?? 0 }}</span>
                    </span>
                  </div>
                  <span v-else class="no-groups">Sin grupos asignados</span>
                </td>
                <td style="text-align: right;">
                  <button class="btn-icon" @click="openEditModal(user)" title="Editar">
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                      <path d="M12 20h9"></path>
                      <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path>
                    </svg>
                  </button>
                  <button class="btn-icon btn-icon-danger" @click="deleteUserAdmin(user.id)" title="Eliminar">
                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                      <polyline points="3 6 5 6 21 6"></polyline>
                      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                      <line x1="10" y1="11" x2="10" y2="17"></line>
                      <line x1="14" y1="11" x2="14" y2="17"></line>
                    </svg>
                  </button>
                </td>
              </tr>
            </tbody>
          </table>

          <div v-else class="empty-state" style="padding: 4rem 2rem;">
            <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-bottom: 1rem;">
              <path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path>
              <circle cx="8.5" cy="7" r="4"></circle>
              <line x1="20" y1="8" x2="20" y2="14"></line>
              <line x1="23" y1="11" x2="17" y2="11"></line>
            </svg>
            <p style="color: var(--text-main); font-weight: 500; font-size: 1.1rem; margin-bottom: 0.5rem;">Cero usuarios</p>
            <p style="color: var(--text-muted); font-size: 0.9rem;">Agrega un usuario para visualizarlo aquí.</p>
          </div>
        </div>
      </div>
    </div>

    <!-- Add User Modal -->
    <div v-if="showAddModal" class="modal-overlay" @click.self="closeModal">
      <div class="modal-content card fade-in">
        <div class="card-header" style="margin-bottom: 1.5rem; padding-bottom: 1rem; display: flex; justify-content: space-between; align-items: center;">
          <h2 class="title" style="font-size: 1.25rem;">Añadir nuevo usuario</h2>
          <button type="button" class="btn-close" @click="closeModal">&times;</button>
        </div>

        <form @submit.prevent="handleAddUser">
          <div class="form-group">
            <label class="form-label" for="new-user-username">Nombre de usuario</label>
            <div class="input-icon">
              <svg class="icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                <circle cx="12" cy="7" r="4"></circle>
              </svg>
              <input id="new-user-username" type="text" v-model="newUser.username" class="form-input" required placeholder="Ej: analista_soc">
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="new-user-password">Contraseña inicial</label>
            <div class="input-icon">
              <svg class="icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
              </svg>
              <input id="new-user-password" type="password" v-model="newUser.password" class="form-input" required placeholder="••••••••">
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="new-user-role">Rol del usuario</label>
            <select id="new-user-role" v-model="newUser.role" class="form-input" required style="padding-left: 1rem;">
              <option value="user">Usuario</option>
              <option value="admin">Administrador</option>
            </select>
          </div>

          <!-- Grupos para nuevo usuario -->
          <div class="form-group">
            <div class="groups-header">
              <span class="form-label">Grupos</span>
              <span class="groups-counter">{{ newUserGroups.length }} seleccionados</span>
            </div>

            <p class="groups-description">Selecciona los grupos a los que tendrá acceso este usuario.</p>

            <div class="groups-container">
              <button
                v-for="group in allGroups"
                :key="group.id"
                type="button"
                class="group-chip"
                :class="{ 'group-chip-selected': newUserGroups.includes(group.id) }"
                :aria-pressed="newUserGroups.includes(group.id)"
                @click="handleNewUserGroupClick(group)"
              >
                <span class="group-status">
                  <svg v-if="newUserGroups.includes(group.id)" xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="20 6 9 17 4 12"></polyline>
                  </svg>
                  <span v-else class="group-status-empty"></span>
                </span>

                <span class="group-name">
                  <span class="group-connection">{{ group.connection }}</span>
                  <span class="group-name-separator">/</span>
                  <span class="group-name-value">{{ group.name }}</span>
                </span>

                <span class="group-agent-count" :title="`${group.agent_count ?? 0} agentes`">{{ group.agent_count ?? 0 }}</span>
              </button>
            </div>
          </div>

          <div v-if="error" class="alert alert-danger fade-in">
            <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
            {{ error }}
          </div>

          <div class="modal-actions" style="margin-top: 1.5rem; display: flex; justify-content: flex-end; gap: 1rem;">
            <button type="button" class="btn btn-outline" @click="closeModal">Cancelar</button>
            <button type="submit" class="btn btn-primary" :disabled="loading">
              <svg v-if="loading" class="spin" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <line x1="12" y1="2" x2="12" y2="6"></line>
                <line x1="12" y1="18" x2="12" y2="22"></line>
                <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line>
                <line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line>
                <line x1="2" y1="12" x2="6" y2="12"></line>
                <line x1="18" y1="12" x2="22" y2="12"></line>
                <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line>
                <line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line>
              </svg>
              <span v-else>Crear Usuario</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Edit User Modal -->
    <div v-if="showEditModal" class="modal-overlay" @click.self="closeModal">
      <div class="modal-content card fade-in">
        <div class="card-header" style="margin-bottom: 1.5rem; padding-bottom: 1rem; display: flex; justify-content: space-between; align-items: center;">
          <h2 class="title" style="font-size: 1.25rem;">Editar usuario</h2>
          <button type="button" class="btn-close" @click="closeModal">&times;</button>
        </div>

        <form @submit.prevent="handleEditUser">
          <div class="form-group">
            <label class="form-label" for="edit-user-username">Nombre de usuario</label>
            <div class="input-icon">
              <svg class="icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                <circle cx="12" cy="7" r="4"></circle>
              </svg>
              <input id="edit-user-username" type="text" v-model="editUser.username" class="form-input" required placeholder="Ej: analista_soc">
            </div>
          </div>

          <div class="form-group">
            <label class="form-label" for="edit-user-role">Rol del usuario</label>
            <select id="edit-user-role" v-model="editUser.role" class="form-input" required style="padding-left: 1rem;">
              <option value="user">Usuario</option>
              <option value="admin">Administrador</option>
            </select>
          </div>

          <!-- Grupos para edición de usuario -->
          <div class="form-group">
            <div class="groups-header">
              <span class="form-label">Grupos</span>
              <span class="groups-counter">{{ addedGroups.length }} seleccionados</span>
            </div>

            <p class="groups-description">Selecciona los grupos a los que tendrá acceso este usuario.</p>

            <div class="groups-container">
              <button
                v-for="group in allGroups"
                :key="group.id"
                type="button"
                class="group-chip"
                :class="{ 'group-chip-selected': addedGroups.includes(group.id) }"
                :aria-pressed="addedGroups.includes(group.id)"
                @click="handleGroupClick(group)"
              >
                <span class="group-status">
                  <svg v-if="addedGroups.includes(group.id)" xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="20 6 9 17 4 12"></polyline>
                  </svg>
                  <span v-else class="group-status-empty"></span>
                </span>

                <span class="group-name">
                  <span class="group-connection">{{ group.connection }}</span>
                  <span class="group-name-separator">/</span>
                  <span class="group-name-value">{{ group.name }}</span>
                </span>

                <span class="group-agent-count" :title="`${group.agent_count ?? 0} agentes`">{{ group.agent_count ?? 0 }}</span>
              </button>
            </div>
          </div>

          <div v-if="error" class="alert alert-danger fade-in">
            <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="8" x2="12" y2="12"></line>
              <line x1="12" y1="16" x2="12.01" y2="16"></line>
            </svg>
            {{ error }}
          </div>

          <div class="modal-actions" style="margin-top: 1.5rem; display: flex; justify-content: flex-end; gap: 1rem;">
            <button type="button" class="btn btn-outline" @click="closeModal">Cancelar</button>
            <button type="submit" class="btn btn-primary" :disabled="loading">
              <svg v-if="loading" class="spin" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <line x1="12" y1="2" x2="12" y2="6"></line>
                <line x1="12" y1="18" x2="12" y2="22"></line>
                <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line>
                <line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line>
                <line x1="2" y1="12" x2="6" y2="12"></line>
                <line x1="18" y1="12" x2="22" y2="12"></line>
                <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line>
                <line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line>
              </svg>
              <span v-else>Guardar</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import userService from '../../application/services/userService'
import Swal from 'sweetalert2'
import groupService from '../../application/services/groupService'

const users = ref([])
const allGroups = ref({})
const addedGroups = ref([])
const newUserGroups = ref([])
const usersGroups = ref({})
const loadingUsers = ref(false)
const isSilentLoading = ref(false)
const usersError = ref('')

const showAddModal = ref(false)
const newUser = ref({ username: '', password: '', role: 'user' })
const error = ref('')
const loading = ref(false)

const showEditModal = ref(false)
const editUser = ref({})
const editUserGroups = ref([])

const translateRole = (role) => {
  if (role === 'admin') return 'Administrador'
  if (role === 'user') return 'Usuario'
  return role || 'Usuario'
}

const fetchUsers = async (silent = false) => {
  isSilentLoading.value = silent
  loadingUsers.value = true
  usersError.value = ''

  try {
    const res = await userService.getUsers()

    let allUsers = []
    if (Array.isArray(res.data)) allUsers = res.data
    else if (res.data && Array.isArray(res.data.data)) allUsers = res.data.data
    else allUsers = res.data || []

    users.value = allUsers

    const res2 = await groupService.getAll()
    allGroups.value = res2.data

    const res3 = await userService.getUsersGroups()
    usersGroups.value = res3.data
  } catch (err) {
    usersError.value = err.response?.data?.detail || 'No se pudieron cargar los administradores.'
  } finally {
    loadingUsers.value = false
    isSilentLoading.value = false
  }
}

const openAddModal = () => {
  newUser.value = { username: '', password: '', role: 'user' }
  newUserGroups.value = []
  error.value = ''
  showAddModal.value = true
}

const closeModal = () => {
  showAddModal.value = false
  error.value = ''
  newUser.value = { username: '', password: '', role: 'user' }
  newUserGroups.value = []

  showEditModal.value = false
  editUser.value = {}
  editUserGroups.value = []
  addedGroups.value = []
}

const handleAddUser = async () => {
  error.value = ''
  loading.value = true

  if (!newUser.value.username || !newUser.value.password) {
    error.value = 'El nombre de usuario y la contraseña no pueden estar vacíos.'
    loading.value = false
    return
  }

  try {
    const payload = {
      username: newUser.value.username.trim(),
      password: newUser.value.password.trim(),
      role: newUser.value.role,
      groups: newUserGroups.value
    }

    await userService.createUser(payload)

    closeModal()
    await fetchUsers(true)

    Swal.fire({
      title: '¡Éxito!',
      text: 'Usuario creado correctamente.',
      icon: 'success',
      background: 'var(--bg-panel)',
      color: 'var(--text-main)',
      confirmButtonColor: 'var(--primary)',
      timer: 2000,
      showConfirmButton: false
    })
  } catch (err) {
    if (err.response && err.response.data && err.response.data.detail) {
      error.value = err.response.data.detail
    } else {
      error.value = 'Error al crear el usuario. Asegúrate de que no exista o de tener los permisos.'
    }
  } finally {
    loading.value = false
  }
}

const handleNewUserGroupClick = (group) => {
  const index = newUserGroups.value.findIndex(id => id == group.id)

  if (index !== -1) {
    newUserGroups.value.splice(index, 1)
  } else {
    newUserGroups.value.push(group.id)
  }
}

const handleGroupClick = (group) => {
  const index = addedGroups.value.findIndex(id => id == group.id)

  if (index !== -1) {
    addedGroups.value.splice(index, 1)
  } else {
    addedGroups.value.push(group.id)
  }
}

const openEditModal = (user) => {
  showEditModal.value = true
  error.value = ''

  editUser.value = {
    id: user.id,
    username: user.username,
    role: user.role
  }

  addedGroups.value = usersGroups.value[user.id]
    ? [...usersGroups.value[user.id]]
    : []

  editUserGroups.value = addedGroups.value.map(groupId => {
    const group = allGroups.value[groupId]
    return group ? `${group.connection}:${group.name}` : ''
  }).filter(Boolean)
}

const handleEditUser = async () => {
  error.value = ''
  loading.value = true

  try {
    const payload = {
      username: editUser.value.username,
      role: editUser.value.role,
      groups: addedGroups.value
    }

    await userService.updateUserByAdmin(editUser.value.id, payload)

    closeModal()
    await fetchUsers(true)

    Swal.fire({
      title: '¡Éxito!',
      text: 'Usuario modificado correctamente.',
      icon: 'success',
      background: 'var(--bg-panel)',
      color: 'var(--text-main)',
      confirmButtonColor: 'var(--primary)',
      timer: 2000,
      showConfirmButton: false
    })
  } catch (err) {
    if (err.response && err.response.data && err.response.data.detail) {
      error.value = err.response.data.detail
    } else {
      error.value = 'Error al modificar el usuario. Asegúrate de que exista o de tener los permisos.'
    }
  } finally {
    loading.value = false
  }
}

const deleteUserAdmin = async (id) => {
  const result = await Swal.fire({
    title: '¿Eliminar usuario?',
    text: 'Esta acción no se puede deshacer.',
    icon: 'warning',
    showCancelButton: true,
    confirmButtonColor: 'var(--danger)',
    cancelButtonColor: 'var(--border)',
    confirmButtonText: 'Sí, eliminar',
    cancelButtonText: 'Cancelar',
    background: 'var(--bg-panel)',
    color: 'var(--text-main)'
  })

  if (result.isConfirmed) {
    try {
      await userService.deleteUser(id)
      await fetchUsers(true)

      Swal.fire({
        title: '¡Eliminado!',
        text: 'El usuario ha sido eliminado.',
        icon: 'success',
        background: 'var(--bg-panel)',
        color: 'var(--text-main)',
        confirmButtonColor: 'var(--primary)',
        timer: 1500,
        showConfirmButton: false
      })
    } catch (err) {
      Swal.fire({
        title: 'Error',
        text: err.response?.data?.detail || 'Error al eliminar el usuario.',
        icon: 'error',
        background: 'var(--bg-panel)',
        color: 'var(--text-main)',
        confirmButtonColor: 'var(--primary)'
      })
    }
  }
}

onMounted(() => {
  fetchUsers()
})

defineExpose({
  users,
  usersError,
  loadingUsers,
  newUser,
  newUserGroups,
  error,
  loading,
  fetchUsers,
  handleAddUser,
  deleteUserAdmin,
  openAddModal,
  closeModal
})
</script>

<style scoped>
.header-actions { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 1.5rem; }
.config-grid { display: grid; grid-template-columns: 1fr; gap: 1.5rem; align-items: start; margin-top: 1rem; }
.card-header { display: flex; align-items: center; gap: 1.25rem; margin-bottom: 2rem; padding-bottom: 1.5rem; border-bottom: 1px solid var(--border); }
.icon-box { width: 48px; height: 48px; background-color: var(--primary-glow); color: var(--primary); border-radius: var(--radius-sm); display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
.input-icon { position: relative; }
.input-icon .icon { position: absolute; left: 1rem; top: 50%; transform: translateY(-50%); color: var(--text-muted); }
.input-icon .form-input { padding-left: 3rem; }

/* Estilos para los Badges de roles */
.badge { padding: 0.25rem 0.6rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; display: inline-block; text-transform: uppercase; letter-spacing: 0.5px; }
.badge-primary { background-color: var(--primary-glow, rgba(59, 130, 246, 0.1)); color: var(--primary, #3b82f6); border: 1px solid rgba(59, 130, 246, 0.2); }
.badge-secondary { background-color: rgba(107, 114, 128, 0.1); color: var(--text-muted, #6b7280); border: 1px solid rgba(107, 114, 128, 0.2); }

/* Grupos asignados en la tabla */
.user-groups-list { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; }
.group-tag { display: inline-flex; align-items: center; gap: 0.3rem; max-width: 100%; padding: 0.3rem 0.45rem 0.3rem 0.6rem; border: 1px solid var(--border); border-radius: 8px; background: var(--bg-hover); color: var(--text-main); font-size: 0.76rem; line-height: 1.2; }
.group-tag-connection { color: var(--primary); font-weight: 600; }
.group-tag-separator, .group-name-separator { color: var(--text-muted); }
.group-tag-name { font-weight: 500; overflow-wrap: anywhere; }
.no-groups { color: var(--text-muted); font-size: 0.8rem; font-style: italic; }
.group-agent-count { min-width: 22px; height: 22px; padding: 0 5px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0; border-radius: 6px; background: var(--bg-panel); border: 1px solid var(--border); color: var(--text-muted); font-size: 0.7rem; font-weight: 700; line-height: 1; }

/* Selector de grupos */
.groups-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.4rem; }
.groups-header .form-label { margin-bottom: 0; }
.groups-counter { font-size: 0.75rem; font-weight: 700; color: var(--primary); background: var(--primary-glow); border: 1px solid color-mix(in srgb, var(--primary) 22%, transparent); padding: 0.3rem 0.7rem; border-radius: 999px; }
.groups-description { font-size: 0.82rem; color: var(--text-muted); margin: 0 0 0.9rem; }
.groups-container { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 0.6rem; padding: 0.9rem; background: var(--bg-hover); border: 1px solid var(--border); border-radius: var(--radius-sm); max-height: 240px; overflow-y: auto; scrollbar-width: thin; }
.group-chip { display: inline-flex; align-items: center; gap: 0.55rem; min-height: 39px; max-width: 100%; padding: 0.45rem 0.65rem; border-radius: 9px; background: var(--bg-panel); border: 1px solid var(--border); color: var(--text-main); font-family: inherit; font-size: 0.82rem; font-weight: 500; cursor: pointer; transition: background 0.18s ease, border-color 0.18s ease, transform 0.18s ease, box-shadow 0.18s ease; }
.group-chip:hover { border-color: var(--primary); background: var(--primary-glow); transform: translateY(-1px); }
.group-chip-selected { background: rgba(34, 197, 94, 0.08); border-color: rgba(34, 197, 94, 0.55); box-shadow: inset 0 0 0 1px rgba(34, 197, 94, 0.08); color: var(--text-main); }
.group-chip-selected:hover { background: rgba(34, 197, 94, 0.14); border-color: #22c55e; }
.group-status { width: 17px; height: 17px; flex-shrink: 0; display: flex; align-items: center; justify-content: center; color: #16a34a; }
.group-status-empty { width: 13px; height: 13px; border: 1.5px solid var(--text-muted); border-radius: 50%; }
.group-name { display: inline-flex; align-items: center; gap: 0.28rem; min-width: 0; white-space: nowrap; }
.group-connection { color: var(--text-muted); font-size: 0.75rem; font-weight: 500; }
.group-name-separator { font-size: 0.75rem; }
.group-name-value { font-weight: 600; overflow-wrap: anywhere; }
.group-chip-selected .group-agent-count { background: rgba(34, 197, 94, 0.12); border-color: rgba(34, 197, 94, 0.25); color: #14532d; }
.group-chip:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }

.alert { padding: 1rem; border-radius: var(--radius-sm); margin-bottom: 1.5rem; font-size: 0.9rem; display: flex; align-items: center; gap: 0.5rem; font-weight: 500; }
.alert-danger { color: var(--danger); background-color: var(--danger-bg); border: 1px solid rgba(239, 68, 68, 0.3); }
.font-medium { font-weight: 500; }
.text-black { color: var(--text-main); font-weight: 400; }
.empty-state { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 3rem; color: var(--text-muted); }
.btn-outline { background-color: transparent; border: 1px solid var(--border); color: var(--text-main); padding: 0.5rem 1rem; border-radius: var(--radius-sm); cursor: pointer; font-size: 0.9rem; transition: all 0.2s ease; }
.btn-outline:hover { background-color: var(--bg-hover); border-color: var(--text-muted); }
.modal-overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; background-color: rgba(0, 0, 0, 0.5); display: flex; align-items: center; justify-content: center; z-index: 1000; backdrop-filter: blur(2px); }
.modal-content { width: 100%; max-width: 560px; max-height: 90vh; overflow-y: auto; position: relative; padding: 2rem; }
.btn-close { background: none; border: none; font-size: 2rem; line-height: 1; cursor: pointer; color: var(--text-muted); transition: color 0.2s; }
.btn-close:hover { color: var(--text-main); }
.btn-icon { background: none; border: none; color: var(--text-muted); cursor: pointer; padding: 0.25rem; border-radius: 4px; transition: all 0.2s; display: inline-flex; align-items: center; justify-content: center; }
.btn-icon:hover { color: var(--primary); background-color: var(--primary-glow); }
.btn-icon-danger:hover { color: var(--danger); background-color: var(--danger-bg); }

@media (max-width: 640px) {
  .header-actions { flex-direction: column; gap: 1rem; }
  .header-actions > div:last-child, .header-actions .btn { width: 100%; }
  .modal-content { padding: 1.25rem; }
  .groups-container { max-height: 200px; padding: 0.7rem; }
  .group-chip { max-width: 100%; }
  .group-name { white-space: normal; text-align: left; }
}
</style>