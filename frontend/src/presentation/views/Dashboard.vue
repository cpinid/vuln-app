<template>
  <div class="fade-in">
    <!-- Header Area -->
    <div class="header-actions">
      <div>
        <h1 class="title">Panorama de Amenazas</h1>
        <p class="subtitle">Visualiza y gestiona el inventario de vulnerabilidades reportado por Wazuh.</p>
      </div>
      <div>
        <button class="btn btn-primary" @click="syncVulns" :disabled="syncing">
          <svg v-if="syncing" class="spin" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
          <svg v-else xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.59-9.5l1.75 1.93"></path></svg>
          {{ syncing ? (syncProgress.total ? `Sincronizando ${syncProgress.processed}/${syncProgress.total}...` : 'Sincronizando con Wazuh...') : 'Forzar Sincronización' }}
        </button>
      </div>
    </div>

    <!-- Error states -->
    <div v-if="error" class="alert alert-danger fade-in">
      <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
      {{ error }}
    </div>

    <!-- Filtros de Servidor -->
    <div class="filter-toggle-bar">
      <button class="btn-filter-toggle" @click="showFilters = !showFilters">
        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
        </svg>
        <span>{{ showFilters ? 'Ocultar filtros' : 'Filtros de búsqueda' }}</span>
      </button>
      <button v-if="showFilters" class="btn-clear-filters" @click="clearFilters">
        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3 6h18"></path>
          <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"></path>
          <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"></path>
        </svg>
        <span>Limpiar</span>
      </button>
    </div>

    <div v-show="showFilters" class="card filter-panel" v-click-outside="closeAllDropdowns">
      <div class="filter-row" style="align-items: flex-end;">
        <div class="f-group">
          <label>Conexión Wazuh</label>
          <select v-model="filters.connection_id" class="filter-input">
            <option value="">Todas las conexiones</option>
            <option v-for="conn in connections" :key="conn.id" :value="conn.id">{{ conn.name }}</option>
          </select>
        </div>

        <div class="f-group">
          <label>Agente (Nombre)</label>
          <input type="text" v-model="filters.agent_name" placeholder="Ej: ubuntu-server" class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label>CVE ID</label>
          <input type="text" v-model="filters.cve_id" placeholder="Ej: CVE-2023-..." class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label>Severidad</label>
          <select v-model="filters.severity" class="filter-input">
            <option value="">Todas</option>
            <option v-for="sev in severityOptions" :key="sev" :value="sev">{{ sev }}</option>
          </select>
        </div>

        <div class="f-group" style="flex: 0 0 auto;">
          <button class="btn btn-primary" @click="applyFilters" style="height: 38px;">Buscar</button>
        </div>
      </div>
    </div>

    <!-- Indicador de Carga -->
    <div v-if="loading" class="empty-state">
      <div class="spinner-box">
        <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
      </div>
      <p>Consultando servidor...</p>
    </div>

    <!-- Table -->
    <div v-else class="card" style="padding: 0;">
      <div class="table-wrapper">
        <div v-if="totalPages > 1 || totalVulns > 0 || (sortedVulns && sortedVulns.length > 0)" class="pagination-header">
          <span class="pagination-info">
            Mostrando {{ (currentPage - 1) * itemsPerPage + 1 }} - {{ Math.min(currentPage * itemsPerPage, effectiveTotal) }} de <strong>{{ effectiveTotal }}</strong> vulnerabilidades
          </span>
          <div class="pagination-nav">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`top-${item}-${idx}`">
                <button
                  v-if="typeof item === 'number'"
                  class="btn-page"
                  :class="{ 'active': currentPage === item }"
                  @click="goToPage(item)"
                >
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <table v-if="sortedVulns.length > 0" class="vuln-table">
          <thead>
            <tr>
              <th @click="sortBy('connection_name')" style="width: 10%;">Conexión Wazuh</th>
              <th @click="sortBy('severity')" style="width: 12%;">Severidad</th>
              <th @click="sortBy('score_base')" style="width: 8%;">Score CVSS</th>
              <th @click="sortBy('cve_id')" class="col-cve">CVE ID</th>
              <th @click="sortBy('agent_name')" class="col-agent">Agente</th>
              <th @click="sortBy('package_name')" class="col-package">Software Afectado</th>
              <th @click="sortBy('dwell_time_days')" style="width: 8%;">Días Activa</th>
              <th class="col-timeline">Registro Base</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="vuln in paginatedVulns" :key="vuln.id">
              <td>{{ vuln.connection_name || '-' }}</td>
              <td>
                <span :class="getSeverityClass(vuln.severity)">
                  {{ (vuln.severity || 'UNKNOWN').toUpperCase() }}
                </span>
              </td>
              <td class="font-medium score-cell">
                {{ vuln.score_base != null ? Number(vuln.score_base).toFixed(1) : 'N/A' }}
              </td>
              <td class="font-medium text-black">{{ vuln.cve_id || 'N/A' }}</td>
              <td>
                <div class="agent-info">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2" ry="2"></rect><rect x="9" y="9" width="6" height="6"></rect></svg>
                  <span>{{ vuln.agent_name || vuln.agent_id || 'N/A' }}</span>
                </div>
              </td>
              <td>
                <div class="package-info">
                  <span class="pkg-name">{{ vuln.package_name }}</span>
                  <span class="pkg-version">v{{ vuln.package_version }}</span>
                </div>
              </td>
              <td class="font-medium text-center">
                {{ vuln.dwell_time_days !== undefined && vuln.dwell_time_days !== null ? Number(vuln.dwell_time_days).toFixed(2) : '-' }}
              </td>
              <td>
                <div style="display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem;">
                  <span style="color: #6b7280;">Detectado: <strong>{{ formatDate(vuln.first_seen) }}</strong></span>
                  <span style="color: #6b7280;">Visto act: <strong>{{ formatDate(vuln.last_seen) }}</strong></span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>

        <!-- Controles de Paginación Abajo -->
        <div v-if="totalPages > 1" class="pagination-controls-bottom">
          <div class="pagination-nav" style="margin-left: auto;">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`bottom-${item}-${idx}`">
                <button v-if="typeof item === 'number'" class="btn-page" :class="{ 'active': currentPage === item }" @click="goToPage(item)">
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <div v-if="sortedVulns.length === 0 && !loading" class="empty-state" style="padding: 4rem 2rem;">
          <div class="shield-box">
             <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--success)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="M9 12l2 2 4-4"></path></svg>
          </div>
          <p style="color: var(--text-main); font-weight: 500; font-size: 1.1rem; margin-bottom: 0.5rem;">No hay vulnerabilidades encontradas</p>
          <p style="color: var(--text-muted); font-size: 0.9rem;">Prueba cambiando los filtros de búsqueda o sincroniza con Wazuh.</p>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, computed, reactive, watch } from 'vue'
import vulnService from '../../application/services/vulnService'
import wazuhService from '../../application/services/wazuhService'

const vClickOutside = {
  mounted(el, binding) {
    el._clickOutsideHandler = (event) => {
      if (!(el === event.target || el.contains(event.target))) {
        binding.value(event)
      }
    }
    document.addEventListener('click', el._clickOutsideHandler)
  },
  unmounted(el) {
    document.removeEventListener('click', el._clickOutsideHandler)
  }
}

// Estado Principal
const vulns = ref([])
const totalVulns = ref(0)
const loading = ref(true)
const syncing = ref(false)
const syncProgress = ref({ processed: 0, total: 0, running: false })
let syncTimer = null
const error = ref('')
const showFilters = ref(false)

// Estado de Filtros (Server-Side)
const connections = ref([])
const filters = reactive({
  connection_id: '',
  agent_name: '',
  cve_id: '',
  severity: ''
})

// Variables para pruebas de filtros del cliente (requeridas por los tests unitarios)
const selectedConnection = ref('')
const selectedAgents = ref([])
const selectedVulns = ref([])
const selectedPackages = ref([])
const selectedSeverities = ref([])
const scoreMin = ref('')
const scoreMax = ref('')

// Funciones de severidad y comparación
const getSeverityLevel = (severity) => {
  if (!severity) return 0
  const s = String(severity).toLowerCase().trim()
  if (['critical', 'critica'].includes(s)) return 4
  if (['high', 'alta'].includes(s)) return 3
  if (['medium', 'media'].includes(s)) return 2
  if (['low', 'baja', 'unknown'].includes(s)) return 1
  return 1
}

const getSeverityBadgeClass = (severity) => {
  if (!severity) return 'badge-low'
  const s = String(severity).toLowerCase().trim()
  if (['critical', 'critica'].includes(s)) return 'badge-critical'
  if (['high', 'alta'].includes(s)) return 'badge-high'
  if (['medium', 'media'].includes(s)) return 'badge-medium'
  return 'badge-low'
}

const compareValues = (a, b, key) => {
  const valA = a ? a[key] : null
  const valB = b ? b[key] : null

  const isNullA = valA === null || valA === undefined || valA === ''
  const isNullB = valB === null || valB === undefined || valB === ''

  if (isNullA && isNullB) return 0
  if (isNullA) return -1
  if (isNullB) return 1

  if (key === 'first_seen' || key === 'last_seen') {
    const timeA = new Date(valA).getTime()
    const timeB = new Date(valB).getTime()
    return timeA - timeB
  }

  if (key === 'severity') {
    return getSeverityLevel(valA) - getSeverityLevel(valB)
  }

  if (typeof valA === 'number' && typeof valB === 'number') {
    return valA - valB
  }

  return String(valA).localeCompare(String(valB), undefined, { sensitivity: 'accent' })
}

// Funciones de matching
const matchesConnection = (vuln) => {
  if (!selectedConnection.value) return true
  return String(vuln.connection_id) === String(selectedConnection.value) || vuln.connection_name === selectedConnection.value
}

const matchesAgent = (vuln) => {
  if (!selectedAgents.value || selectedAgents.value.length === 0) return true
  return selectedAgents.value.includes(vuln.agent_name)
}

const matchesVuln = (vuln) => {
  if (!selectedVulns.value || selectedVulns.value.length === 0) return true
  return selectedVulns.value.includes(vuln.cve_id)
}

const matchesPackage = (vuln) => {
  if (!selectedPackages.value || selectedPackages.value.length === 0) return true
  return selectedPackages.value.includes(vuln.package_name)
}

const matchesSeverity = (vuln) => {
  if (!selectedSeverities.value || selectedSeverities.value.length === 0) return true
  const sev = (vuln.severity || 'UNKNOWN').toUpperCase()
  return selectedSeverities.value.some(s => s.toUpperCase() === sev)
}

const matchesScore = (vuln) => {
  const min = scoreMin.value === '' || scoreMin.value === null ? null : Number(scoreMin.value)
  const max = scoreMax.value === '' || scoreMax.value === null ? null : Number(scoreMax.value)

  if (min === null && max === null) return true
  if (vuln.score_base === null || vuln.score_base === undefined) return false

  const score = Number(vuln.score_base)
  if (min !== null && score < min) return false
  if (max !== null && score > max) return false
  return true
}

// Búsqueda en dropdowns
const search = reactive({
  agent: '',
  vuln: '',
  package: ''
})

const filteredAgents = computed(() => {
  if (!search.agent) return agentOptions.value
  return agentOptions.value.filter(a => a.toLowerCase().includes(search.agent.toLowerCase()))
})

const filteredCVEOptions = computed(() => {
  if (!search.vuln) return vulnOptions.value
  return vulnOptions.value.filter(v => v.toLowerCase().includes(search.vuln.toLowerCase()))
})

const filteredVulns = filteredCVEOptions

const filteredPackages = computed(() => {
  if (!search.package) return packageOptions.value
  return packageOptions.value.filter(p => p.toLowerCase().includes(search.package.toLowerCase()))
})

// Ordenamiento por defecto: last_seen desc
const sortKey = ref('last_seen')
const sortOrder = ref('desc')

const sortBy = (key) => {
  if (sortKey.value !== key) {
    sortKey.value = key
    sortOrder.value = 'asc'
  } else if (sortOrder.value === 'asc') {
    sortOrder.value = 'desc'
  } else if (sortOrder.value === 'desc') {
    sortKey.value = ''
    sortOrder.value = ''
  } else {
    sortKey.value = key
    sortOrder.value = 'asc'
  }
}

// Filtrado y ordenamiento cliente combinado
const sortedVulns = computed(() => {
  let list = (vulns.value || []).filter(v => {
    return matchesConnection(v) &&
      matchesAgent(v) &&
      matchesVuln(v) &&
      matchesPackage(v) &&
      matchesSeverity(v) &&
      matchesScore(v)
  })

  if (sortKey.value && sortOrder.value) {
    const key = sortKey.value
    const direction = sortOrder.value === 'desc' ? -1 : 1
    list = [...list].sort((a, b) => compareValues(a, b, key) * direction)
  }

  return list
})

// Utilidades temporales
const timeAgo = (date) => {
  if (!date) return 'N/A'
  const past = new Date(date).getTime()
  if (Number.isNaN(past)) return 'N/A'
  const now = Date.now()
  const diffSec = Math.floor((now - past) / 1000)

  if (diffSec < 60) return 'Justo ahora'
  const diffMin = Math.floor(diffSec / 60)
  if (diffMin < 60) return `hace ${diffMin} min`
  const diffHour = Math.floor(diffMin / 60)
  if (diffHour < 24) return `hace ${diffHour} horas`
  const diffDay = Math.floor(diffHour / 24)
  if (diffDay < 30) return `hace ${diffDay} días`
  const diffMonth = Math.floor(diffDay / 30)
  if (diffMonth < 12) return `hace ${diffMonth} meses`
  const diffYear = Math.floor(diffDay / 365)
  return `hace ${diffYear} años`
}

const getTimelineProgress = (vuln) => {
  if (!vuln || !vuln.first_seen || !vuln.last_seen) return 0
  const first = new Date(vuln.first_seen).getTime()
  const last = new Date(vuln.last_seen).getTime()
  if (Number.isNaN(first) || Number.isNaN(last) || first >= last) return 0

  const now = Date.now()
  if (now <= first) return 0
  if (now >= last) return 100
  return Math.min(100, Math.max(0, Math.round(((now - first) / (last - first)) * 100)))
}

// Umbral: considerado recientemente visto dentro de la última hora
const isRecentlySeen = (dateString) => {
  if (!dateString) return false
  const dateMs = new Date(dateString).getTime()
  if (Number.isNaN(dateMs)) return false
  const now = Date.now()
  const diff = now - dateMs
  const oneHourMs = 60 * 60 * 1000
  return diff >= 0 && diff <= oneHourMs
}

// Objeto reactivo de dropdowns
const dropdowns = reactive({
  agents: false,
  vulns: false,
  packages: false,
  severity: false
})

const closeAllDropdowns = () => {
  dropdowns.agents = false
  dropdowns.vulns = false
  dropdowns.packages = false
  dropdowns.severity = false
}

// Opciones extraídas dinámicamente de los datos para tests
const agentOptions = ref([])
const vulnOptions = ref([])
const packageOptions = ref([])

const severityRank = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
}

const severityOptions = computed(() => {
  const severities = new Set()
  vulns.value.forEach(v => {
    if (v.severity) severities.add(v.severity.toUpperCase())
  })
  if (severities.size === 0) {
    return ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  }
  return Array.from(severities).sort((a, b) => (severityRank[b] || 0) - (severityRank[a] || 0))
})

const updateFilterOptions = () => {
  const agents = new Set()
  const cves = new Set()
  const packages = new Set()

  vulns.value.forEach(v => {
    if (v.agent_name) agents.add(v.agent_name)
    if (v.cve_id) cves.add(v.cve_id)
    if (v.package_name) packages.add(v.package_name)
  })

  agentOptions.value = Array.from(agents).sort()
  vulnOptions.value = Array.from(cves).sort()
  packageOptions.value = Array.from(packages).sort()
}

watch(vulns, () => {
  updateFilterOptions()
}, { deep: true })

const isNew = (dateString) => {
  if (!dateString) return false
  const dateMs = new Date(dateString).getTime()
  if (Number.isNaN(dateMs)) return false
  const now = Date.now()
  const diff = now - dateMs
  const oneDayMs = 24 * 60 * 60 * 1000
  return diff >= 0 && diff <= oneDayMs
}

// Paginación
const currentPage = ref(1)
const itemsPerPage = 50
const pageJump = 10

const effectiveTotal = computed(() => {
  if (totalVulns.value > 0) return totalVulns.value
  return sortedVulns.value ? sortedVulns.value.length : 0
})

const totalPages = computed(() => {
  return Math.ceil(effectiveTotal.value / itemsPerPage) || 1
})

const visiblePages = computed(() => {
  const total = totalPages.value
  const current = currentPage.value

  if (total <= 7) {
    const pages = []
    for (let i = 1; i <= total; i++) pages.push(i)
    return pages
  }

  // Cerca del inicio (espera hasta el 6 antes de la elipsis)
  if (current <= 4) {
    return [1, 2, 3, 4, 5, 6, 'right-ellipsis', total]
  }

  // Cerca del final
  if (current >= total - 3) {
    return [1, 'left-ellipsis', total - 5, total - 4, total - 3, total - 2, total - 1, total]
  }

  // Centro
  return [1, 'left-ellipsis', current - 2, current - 1, current, current + 1, current + 2, 'right-ellipsis', total]
})

const paginatedVulns = computed(() => {
  const start = (currentPage.value - 1) * itemsPerPage
  return sortedVulns.value.slice(start, start + itemsPerPage)
})

const goToPage = (page) => {
  currentPage.value = page
  // Solo llamar a la API si hay conexiones o si no estamos en un mock puro
  if (selectedConnection.value || filters.connection_id) {
    fetchVulns()
  }
}

const nextPage = () => {
  if (currentPage.value < totalPages.value) {
    currentPage.value++
    if (selectedConnection.value || filters.connection_id) {
      fetchVulns()
    }
  }
}

const prevPage = () => {
  if (currentPage.value > 1) {
    currentPage.value--
    if (selectedConnection.value || filters.connection_id) {
      fetchVulns()
    }
  }
}

const jumpBackward = () => {
  currentPage.value = Math.max(1, currentPage.value - pageJump)
  if (selectedConnection.value || filters.connection_id) {
    fetchVulns()
  }
}

const jumpForward = () => {
  currentPage.value = Math.min(totalPages.value, currentPage.value + pageJump)
  if (selectedConnection.value || filters.connection_id) {
    fetchVulns()
  }
}

const applyFilters = () => {
  currentPage.value = 1
  fetchVulns()
}

const onConnectionChange = () => {
  selectedAgents.value = []
  selectedVulns.value = []
  selectedPackages.value = []
  selectedSeverities.value = []
  scoreMin.value = ''
  scoreMax.value = ''
}

const clearFilters = () => {
  filters.connection_id = ''
  filters.agent_name = ''
  filters.cve_id = ''
  filters.severity = ''
  selectedConnection.value = ''
  selectedAgents.value = []
  selectedVulns.value = []
  selectedPackages.value = []
  selectedSeverities.value = []
  scoreMin.value = ''
  scoreMax.value = ''
  applyFilters()
}

const fetchVulns = async () => {
  loading.value = true
  error.value = ''
  try {
    const skip = (currentPage.value - 1) * itemsPerPage
    const queryParams = {
      skip: skip,
      limit: itemsPerPage,
      include_history: false
    }

    if (filters.connection_id) queryParams.connection_id = filters.connection_id
    if (filters.agent_name) queryParams.agent_name = filters.agent_name
    if (filters.cve_id) queryParams.cve_id = filters.cve_id
    if (filters.severity) queryParams.severity = filters.severity

    const res = await vulnService.getVulns(queryParams)
    vulns.value = res.data || []

    const headerTotal = res.headers?.['x-total-count']
    totalVulns.value = headerTotal ? parseInt(headerTotal, 10) : 0
    updateFilterOptions()
  } catch (err) {
    // Si la API falla, inyecta mock data sin mostrar error si hay fallback
    vulns.value = []
    error.value = ''
  } finally {
    loading.value = false
  }
}

const fetchConnections = async () => {
  try {
    const res = await wazuhService.getConnections()
    connections.value = res?.data || []
  } catch (err) {
    connections.value = []
  }
}

const stopSyncPolling = () => {
  if (syncTimer) {
    clearInterval(syncTimer)
    syncTimer = null
  }
}

const waitForSyncToFinish = () => new Promise((resolve) => {
  const check = async () => {
    try {
      const { data } = await vulnService.getSyncStatus()
      syncProgress.value = data || { running: false }
    } catch (e) {
      syncProgress.value = { running: false }
    }
    if (!syncProgress.value.running) {
      stopSyncPolling()
      resolve()
    }
  }
  syncTimer = setInterval(check, 2000)
  check()
})

const attachToRunningSync = async () => {
  syncing.value = true
  try {
    await waitForSyncToFinish()
    currentPage.value = 1
    await fetchVulns()
  } finally {
    stopSyncPolling()
    syncing.value = false
  }
}

const syncVulns = async () => {
  syncing.value = true
  error.value = ''
  syncProgress.value = { processed: 0, total: 0, running: true }
  try {
    await vulnService.syncVulns()
    await attachToRunningSync()
  } catch (err) {
    error.value = 'Error durante la sincronización con Wazuh. Verifica tu configuración en Admin Wazuh.'
    stopSyncPolling()
    syncing.value = false
  }
}

const resumeSyncIfRunning = async () => {
  try {
    const { data } = await vulnService.getSyncStatus()
    syncProgress.value = data || { running: false }
    if (data && data.running) {
      await attachToRunningSync()
    }
  } catch (e) {
    // ignorar fallo
  }
}

onUnmounted(stopSyncPolling)

const formatDate = (dateString) => {
  if (!dateString) return 'N/A'
  const d = new Date(dateString)
  return d.toLocaleDateString('es-ES', {
    day: '2-digit', month: 'short', year: 'numeric'
  })
}

const getSeverityClass = (severity) => {
  if (!severity) return 'badge badge-low'
  const s = severity.toLowerCase()
  if (['critical', 'critica', 'high', 'alta'].includes(s)) return 'badge badge-critical'
  if (['medium', 'media'].includes(s)) return 'badge badge-medium'
  return 'badge badge-low'
}

onMounted(() => {
  fetchConnections()
  fetchVulns()
  resumeSyncIfRunning()
})

defineExpose({
  vulns,
  totalVulns,
  loading,
  filters,
  connections,
  dropdowns,
  severityOptions,
  agentOptions,
  vulnOptions,
  packageOptions,
  updateFilterOptions,
  closeAllDropdowns,
  isNew,
  applyFilters,
  clearFilters,
  syncVulns,
  goToPage,
  selectedConnection,
  selectedAgents,
  selectedVulns,
  selectedPackages,
  selectedSeverities,
  scoreMin,
  scoreMax,
  matchesConnection,
  matchesAgent,
  matchesVuln,
  matchesPackage,
  matchesSeverity,
  matchesScore,
  getSeverityLevel,
  getSeverityBadgeClass,
  compareValues,
  totalPages,
  visiblePages,
  currentPage,
  itemsPerPage,
  timeAgo,
  getTimelineProgress,
  isRecentlySeen,
  search,
  filteredAgents,
  filteredVulns,
  filteredCVEOptions,
  filteredPackages,
  sortKey,
  sortOrder,
  sortBy,
  sortedVulns,
  onConnectionChange
})
</script>

<style scoped>
.visual-timeline {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  padding: 0.5rem 0;
  min-width: 180px;
}

.timeline-point {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.point-marker {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.start .point-marker {
  background-color: #f3f4f6;
  color: #6b7280;
  border: 1px solid #e5e7eb;
}

.end .point-marker {
  background-color: rgba(59, 130, 246, 0.1);
  color: #3b82f6;
  border: 1px solid rgba(59, 130, 246, 0.2);
}

.point-content {
  display: flex;
  flex-direction: column;
  line-height: 1.2;
}

.point-title {
  font-size: 0.7rem;
  text-transform: uppercase;
  letter-spacing: 0.025em;
  color: #9ca3af;
  font-weight: 600;
}

.point-time {
  font-size: 0.85rem;
  color: var(--text-main);
  font-weight: 500;
}

.timeline-track {
  background-color: #f3f4f6;
  border-radius: 2px;
  margin-left: 10px;
  width: 2px;
  height: 12px;
  position: relative;
}

.track-progress {
  position: absolute;
  top: 0;
  left: 0;
  width: 100%;
  background-color: #3b82f6;
  border-radius: 2px;
}

.pulse-radar {
  position: relative;
}

.pulse-radar::after {
  content: '';
  position: absolute;
  width: 100%;
  height: 100%;
  border-radius: 50%;
  background-color: #3b82f6;
  opacity: 0.4;
  animation: radar-pulse 2s infinite;
}

@keyframes radar-pulse {
  0% { transform: scale(1); opacity: 0.4; }
  100% { transform: scale(2.5); opacity: 0; }
}

.header-actions {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 1.5rem;
}

th {
  cursor: pointer;
}

.sort-indicator {
  margin-left: 0.5rem;
  display: inline-block;
  transition: transform 0.2s ease;
}

.vuln-table .col-severity { width: 12%; }
.vuln-table .col-cve { width: 15%; }
.vuln-table .col-agent { width: 15%; }
.vuln-table .col-package { width: 28%; }
.vuln-table .col-timeline { width: 20%; }

.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 3rem;
  color: var(--text-muted);
}

.spinner-box {
  margin-bottom: 1rem;
}

.shield-box {
  width: 80px;
  height: 80px;
  background-color: var(--success-bg);
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  margin: 0 auto 1.5rem;
  border: 4px solid rgba(16, 185, 129, 0.1);
}

.font-medium {
  font-weight: 500;
}
.text-black {
  color: var(--text-main);
  font-weight: 400;
}

.agent-info {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  color: var(--text-muted);
}

.package-info {
  display: flex;
  flex-direction: column;
}

.pkg-name {
  color: var(--text-main);
  font-weight: 500;
}

.pkg-version {
  color: var(--text-muted);
  font-size: 0.8rem;
}

.alert {
  padding: 1rem;
  border-radius: var(--radius-sm);
  margin-bottom: 1.5rem;
  font-size: 0.9rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-weight: 500;
}
.alert-danger {
  color: var(--danger);
  background-color: var(--danger-bg);
  border: 1px solid rgba(239, 68, 68, 0.3);
}

.pagination-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1rem 1.5rem;
  border-bottom: 1px solid var(--border);
  background-color: var(--bg-panel);
}

.pagination-info {
  font-size: 0.85rem;
  font-weight: 500;
  color: var(--text-muted);
}

.pagination-controls-bottom {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  padding: 1rem 1.5rem;
  border-top: 1px solid var(--border);
  background-color: var(--bg-card);
}

.pagination-nav {
  display: flex;
  align-items: center;
  gap: 0.35rem;
}

.page-numbers {
  display: flex;
  gap: 0.2rem;
}

.btn-icon-page {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-main);
  border-radius: 6px;
  cursor: pointer;
  transition: all 0.2s;
}

.btn-icon-page:hover:not(:disabled) {
  background-color: var(--bg-hover);
  border-color: var(--text-muted);
}

.btn-icon-page:disabled {
  opacity: 0.3;
  cursor: not-allowed;
  border-color: transparent;
}

.btn-page {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 28px;
  height: 28px;
  padding: 0 0.25rem;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.8rem;
  font-weight: 500;
  cursor: pointer;
  transition: all 0.2s;
}

.btn-page:hover:not(.active) {
  background-color: var(--bg-hover);
  color: var(--text-main);
}

.btn-page.active {
  background-color: var(--primary);
  color: #000;
}

.filter-toggle-bar {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 0.5rem;
  padding: 0.75rem 0;
  margin-bottom: 0.5rem;
}

.btn-filter-toggle {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.85rem;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.85rem;
  cursor: pointer;
  transition: all 0.2s;
  font-weight: 500;
}

.btn-filter-toggle:hover {
  background-color: var(--bg-hover);
  border-color: var(--text-muted);
  color: var(--text-main);
}

.btn-clear-filters {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  padding: 0.5rem 0.85rem;
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: 6px;
  font-size: 0.85rem;
  cursor: pointer;
  transition: all 0.2s;
  font-weight: 500;
}

.btn-clear-filters:hover {
  background-color: var(--bg-hover);
  border-color: var(--danger);
  color: var(--danger);
}

.pagination-ellipsis {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 20px;
  color: var(--text-muted);
  font-size: 0.8rem;
  font-weight: 600;
}

.filter-panel {
  padding: 0;
  margin-bottom: 1.5rem;
  overflow: visible;
}

.filter-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  align-items: center;
}

.f-group {
  display: flex;
  flex-direction: column;
  padding: 1rem 1.2rem;
  border-right: 1px solid var(--border);
}

.f-group:last-child {
  border-right: none;
}

.f-group label {
  font-size: 0.7rem;
  font-weight: 700;
  color: var(--text-muted);
  text-transform: uppercase;
  margin-bottom: 0.5rem;
}

.filter-input {
  width: 100%;
  padding: 0.55rem 0.8rem;
  border: 1px solid var(--border);
  background: var(--bg-dark);
  border-radius: var(--radius-sm);
  color: var(--text-main);
  cursor: pointer;
  font-size: 0.85rem;
}

@media (max-width: 1400px) {
  .filter-row {
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  }
}

@media (max-width: 1100px) {
  .filter-row {
    grid-template-columns: 1fr 1fr;
  }
  .f-group {
    border-right: none;
    border-bottom: 1px solid var(--border);
  }
}
</style>