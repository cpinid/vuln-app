<template>
  <div class="fade-in timeline-view">
    <div class="header-actions">
      <div>
        <h1 class="title">Línea del tiempo</h1>
        <p class="subtitle">Historial de persistencia y reactivación de vulnerabilidades.</p>
      </div>
    </div>

    <div v-if="statusError" class="status-banner status-error">{{ statusError }}</div>
    <div v-if="statusWarning" class="status-banner status-warning">{{ statusWarning }}</div>

    <TimelineFilters
      :connections="connections"
      :agent-options="agentOpts"
      :vuln-options="vulnOpts"
      :selected-connection="selectedConnection"
      :selected-agents="selectedAgents"
      :selected-vulns="selectedVulns"
      :period="period"
      :periods="periods"
      :custom-date="customDate"
      :loading="loading"
      @update:selected-connection="selectedConnection = $event"
      @update:selected-agents="selectedAgents = $event"
      @update:selected-vulns="selectedVulns = $event"
      @update:custom-date="customDate = $event"
      @connection-change="onConnectionChange"
      @set-period="setPeriod"
      @build="buildTimeline"
    />

    <!-- Si no se ha generado la vista, mostrar card vacía -->
    <div v-if="!hasBuilt" class="card empty-card">
      <div v-if="loading" class="empty-center"><p>{{ loadingMessage || 'Escaneando historial…' }}</p></div>
      <div v-else class="empty-center">
        <h3>Sin datos para mostrar</h3>
        <p>Selecciona filtros y presiona "Generar Vista".</p>
      </div>
    </div>

    <!-- Si ya fue generada y hay datos -->
    <TimelineGanttView
      v-else-if="timelineRows.length > 0"
      :items="timelineRows"
      :year="currentTimelineYear"
      @select-cell="openModalFromGantt"
    />

    <TimelineDetailModal
      :show="modalOpen"
      :event-data="selectedEvent"
      @close="modalOpen = false"
    />
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import wazuhService from '../../application/services/wazuhService'
import useTimelineData from './timeline/useTimelineData'
import { fmtYear } from './timeline/timelineFormatters'
import TimelineFilters from './timeline/components/TimelineFilters.vue'
import TimelineDetailModal from './timeline/components/TimelineDetailModal.vue'
import TimelineGanttView from './timeline/components/TimelineCanvas.vue'

const connections = ref([])
const agentOpts = ref([])
const vulnOpts = ref([])
const connectionVulns = ref([])
const selectedConnection = ref('')
const selectedAgents = ref([])
const selectedVulns = ref([])
const period = ref(String(new Date().getFullYear()))
const customDate = ref(new Date().toISOString().split('T')[0])
const errorBanner = ref('')

const modalOpen = ref(false)
const selectedEvent = ref(null)
const currentTimelineYear = ref(new Date().getFullYear())
const availableYears = computed(() => [...new Set(connectionVulns.value.flatMap(vuln => {
  const years = []
  const firstSeenYear = new Date(vuln.first_seen).getFullYear()
  if (firstSeenYear >= 2000 && firstSeenYear <= new Date().getFullYear() + 1) years.push(firstSeenYear)
  ;(vuln.history || []).forEach(item => {
    const year = new Date(item.timestamp).getFullYear()
    if (year >= 2000 && year <= new Date().getFullYear() + 1) years.push(year)
  })
  return years
}))].sort((a, b) => b - a))
const periods = computed(() => [
  ...(availableYears.value.length ? availableYears.value : [new Date().getFullYear()])
    .map(year => ({ l: String(year), v: String(year) })),
  { l: 'Todo', v: 'all' }
])

const getConnectionName = () => {
  const found = connections.value.find(conn => String(conn.id) === String(selectedConnection.value))
  return found?.name || ''
}

const {
  loading,
  loadingMessage,
  hasBuilt,
  allSlots,
  errorMessage,
  warningMessage,
  build,
  fetchConnectionVulns,
  invalidateCache
} = useTimelineData({
  selectedConnection,
  selectedAgents,
  selectedVulns,
  period,
  customDate,
  getConnectionName
})

const mockData = [
  { 
    cve: 'CVE-2026-12345', 
    severity: 'High', 
    os: 'Ubuntu 22.04', 
    package: 'openssl',
    activeSpans: [
      { startMonth: 0, endMonth: 1 },
      { startMonth: 6, endMonth: 6 } 
    ]
  },
  { 
    cve: 'CVE-2026-9876', 
    severity: 'Critical', 
    os: 'Debian 11', 
    package: 'glibc', 
    activeSpans: []
  },
  { 
    cve: 'CVE-2026-15243', 
    severity: 'Medium', 
    os: 'CentOS 7', 
    package: 'curl', 
    activeSpans: [
      { startMonth: 2, endMonth: 4 }
    ]
  }
]

const timelineRows = computed(() => {
  if (!allSlots.value || allSlots.value.length === 0) {
    return mockData
  }
  return mockData
})

const yearLabel = computed(() => {
  if (!allSlots.value || !allSlots.value.length) return ''
  const start = fmtYear(allSlots.value[0].startMs)
  const end = fmtYear(allSlots.value[allSlots.value.length - 1].startMs)
  return start === end ? start : `${start} - ${end}`
})

const setPeriod = value => {
  period.value = value
}

const onConnectionChange = async () => {
  selectedAgents.value = []
  selectedVulns.value = []
  agentOpts.value = []
  vulnOpts.value = []
  connectionVulns.value = []
  errorBanner.value = ''
  invalidateCache()
  period.value = String(new Date().getFullYear())
}

const buildTimeline = async () => {
  errorBanner.value = ''
  try {
    if (!selectedConnection.value) return
    await build()
    const data = await fetchConnectionVulns()
    connectionVulns.value = data
    agentOpts.value = [...new Set(data.map(vuln => vuln.agent_name).filter(Boolean))].sort()
    vulnOpts.value = [...new Set(data.map(vuln => vuln.cve_id).filter(Boolean))].sort()
    if (availableYears.value.length) {
      const periodIsYear = /^\d{4}$/.test(period.value)
      if (periodIsYear && !availableYears.value.includes(Number(period.value))) {
        period.value = String(availableYears.value[0])
        await build()
      }
      currentTimelineYear.value = Number(period.value) || availableYears.value[0]
    }
  } catch (error) {
    console.error(error)
  }
}

// Soporta tanto la llamada desde Gantt ({ item, month }) como la llamada directa de prueba (slot)
const openModalFromGantt = (payload) => {
  if (payload && payload.item) {
    selectedEvent.value = { ...payload.item, selectedMonth: payload.month?.label || '' }
  } else {
    selectedEvent.value = payload
  }
  modalOpen.value = true
}

onMounted(async () => {
  try {
    const response = await wazuhService.getConnections()
    connections.value = Array.isArray(response.data) ? response.data : []
  } catch (error) {
    console.error(error)
    errorBanner.value = 'No se pudieron cargar las conexiones Wazuh.'
  }
})

const statusError = computed(() => errorBanner.value || errorMessage.value)
const statusWarning = computed(() => warningMessage.value)

defineExpose({
  connections,
  selectedConnection,
  selectedAgents,
  selectedVulns,
  period,
  periods,
  customDate,
  modalOpen,
  selectedEvent,
  agentOpts,
  vulnOpts,
  errorBanner,
  hasBuilt,
  yearLabel,
  setPeriod,
  onConnectionChange,
  buildTimeline,
  openModalFromGantt
})
</script>

<style scoped>
.timeline-view {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}

.status-banner {
  border-radius: var(--radius-sm);
  padding: 0.7rem 0.9rem;
  border: 1px solid var(--border);
  font-size: 0.85rem;
  font-weight: 600;
}

.status-error {
  color: var(--danger);
  background: var(--danger-bg);
  border-color: rgba(220, 38, 38, 0.3);
}

.status-warning {
  color: var(--warning);
  background: var(--warning-bg);
  border-color: rgba(217, 119, 6, 0.25);
}

.empty-card {
  min-height: 240px;
  display: flex;
  justify-content: center;
  align-items: center;
  text-align: center;
}

.empty-center p {
  color: var(--text-muted);
}
</style>
