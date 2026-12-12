import { ref, onMounted, computed, reactive, watch } from 'vue'
import vulnService from '../../application/services/vulnService'
import wazuhService from '../../application/services/wazuhService'
import agentService from '../../application/services/agentService'
import useDashboardFilters from './useDashboardFilters'
import useDashboardSync from './useDashboardSync'

export default function useDashboardState() {
  // Estado Principal
  const vulns = ref([])
  const totalVulns = ref(0)
  const loading = ref(true)
  const syncing = ref(false)
  const syncProgress = ref({ processed: 0, total: 0, running: false })
  const error = ref('')
  const showFilters = ref(false)
  const agents = ref([])
  const agentsLoading = ref(false)
  
  // Estado de Filtros (Server-Side)
  const connections = ref([])
  const filters = reactive({
    connection_id: '',
    agent_name: '',
    cve_id: '',
    package_name: '',
    severity: '',
    first_seen_since: '',
    first_seen_until: ''
  })
  
  const {
    selectedConnection,
    selectedAgents,
    selectedVulns,
    selectedPackages,
    selectedSeverities,
    scoreMin,
    scoreMax,
    getSeverityLevel,
    getSeverityBadgeClass,
    compareValues,
    matchesConnection,
    matchesAgent,
    matchesVuln,
    matchesPackage,
    matchesSeverity,
    matchesScore,
    search,
    filteredAgents,
    filteredVulns,
    filteredCVEOptions,
    filteredPackages,
    sortKey,
    sortOrder,
    sortBy,
    sortedVulns,
    timeAgo,
    getTimelineProgress,
    isRecentlySeen,
    dropdowns,
    closeAllDropdowns,
    agentOptions,
    vulnOptions,
    packageOptions,
    updateFilterOptions,
    isNew,
  } = useDashboardFilters(vulns)

  watch(selectedConnection, value => {
    if (String(filters.connection_id || '') !== String(value || '')) {
      filters.connection_id = value || ''
    }
  })
  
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
  
  // El backend ya devuelve SOLO la página pedida (skip/limit), así que no hay
  // que volver a cortar el arreglo (eso dejaba las páginas 2+ vacías).
  const paginatedVulns = computed(() => sortedVulns.value)
  
  const goToPage = (page) => {
    currentPage.value = page
    fetchVulns()
  }
  
  const nextPage = () => {
    if (currentPage.value < totalPages.value) {
      currentPage.value++
      fetchVulns()
    }
  }
  
  const prevPage = () => {
    if (currentPage.value > 1) {
      currentPage.value--
      fetchVulns()
    }
  }
  
  const jumpBackward = () => {
    currentPage.value = Math.max(1, currentPage.value - pageJump)
    fetchVulns()
  }
  
  const jumpForward = () => {
    currentPage.value = Math.min(totalPages.value, currentPage.value + pageJump)
    fetchVulns()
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
  
  const onDashboardConnectionChange = async () => {
    selectedConnection.value = filters.connection_id
    onConnectionChange()
    filters.agent_name = ''
    filters.cve_id = ''
    filters.package_name = ''
    currentPage.value = 1
    await fetchVulns()
  }
  
  const clearFilters = () => {
    filters.connection_id = ''
    filters.agent_name = ''
    filters.cve_id = ''
    filters.package_name = ''
    filters.severity = ''
    filters.first_seen_since = ''
    filters.first_seen_until = ''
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
      if (filters.package_name) queryParams.package_name = filters.package_name
      if (filters.severity) queryParams.severity = filters.severity
      if (filters.first_seen_since) queryParams.first_seen_since = new Date(filters.first_seen_since).toISOString()
      if (filters.first_seen_until) queryParams.first_seen_until = new Date(filters.first_seen_until).toISOString()
  
      const res = await vulnService.getVulns(queryParams)
      vulns.value = res.data || []
  
      const headerTotal = res.headers?.['x-total-count']
      totalVulns.value = headerTotal ? Number.parseInt(headerTotal, 10) : 0
      updateFilterOptions()
    } catch {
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
    } catch {
      connections.value = []
    }
  }

  const fetchAgents = async () => {
    agentsLoading.value = true
    try {
      const res = await agentService.getAgents()
      agents.value = Array.isArray(res?.data) ? res.data : []
    } catch {
      agents.value = []
    } finally {
      agentsLoading.value = false
    }
  }
  
  const {
    stopSyncPolling,
    waitForSyncToFinish,
    attachToRunningSync,
    syncVulns,
    resumeSyncIfRunning
  } = useDashboardSync({ fetchVulns, currentPage, syncing, syncProgress, error })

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

  const AGENT_STATUS_LABELS = {
    active: 'Activo',
    disconnected: 'Desconectado',
    pending: 'Pendiente',
    never_connected: 'Nunca conectado',
    unknown: 'Desconocido'
  }

  const formatAgentStatus = (status) => {
    return AGENT_STATUS_LABELS[String(status || '').toLowerCase()] || AGENT_STATUS_LABELS.unknown
  }

  const getAgentStatusClass = (status) => {
    const s = String(status || '').toLowerCase()
    if (s === 'active') return 'agent-status agent-status-active'
    if (['disconnected', 'never_connected'].includes(s)) return 'agent-status agent-status-offline'
    return 'agent-status agent-status-unknown'
  }
  
  onMounted(() => {
    fetchConnections()
    fetchVulns()
    fetchAgents()
    resumeSyncIfRunning()
  })
  
  return {
    vulns,
    totalVulns,
    loading,
    syncing,
    syncProgress,
    error,
    showFilters,
    connections,
    agents,
    agentsLoading,
    fetchAgents,
    filters,
    dropdowns,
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
    effectiveTotal,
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
    paginatedVulns,
    onConnectionChange,
    onDashboardConnectionChange,
    fetchVulns,
    fetchConnections,
    stopSyncPolling,
    waitForSyncToFinish,
    attachToRunningSync,
    resumeSyncIfRunning,
    formatDate,
    getSeverityClass,
    formatAgentStatus,
    getAgentStatusClass,
    nextPage,
    prevPage,
    jumpBackward,
    jumpForward
  }
}
