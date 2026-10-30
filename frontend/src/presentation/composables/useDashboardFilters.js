import { computed, reactive, ref, watch } from 'vue'

export default function useDashboardFilters(vulns) {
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

  return {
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
    severityOptions,
    updateFilterOptions,
    isNew,
  }
}
