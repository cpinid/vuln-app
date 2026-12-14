<template>
  <section class="timeline-integration">
    <div class="timeline-section-heading">
      <div>
        <h2 class="section-title">Línea del tiempo</h2>
        <p class="section-subtitle">Historial real de detecciones, reactivaciones y resoluciones.</p>
      </div>
    </div>

    <TimelineFilters
      :connections="connections"
      :agent-options="agentOptions"
      :group-options="groupOptions"
      :severity-options="severityOptions"
      :selected-connection="selectedConnection"
      :selected-agents="selectedAgents"
      :selected-groups="selectedGroups"
      :selected-severities="selectedSeverities"
      :date-from="dateFrom"
      :date-to="dateTo"
      :loading="loading || refreshingCache"
      @update:selected-connection="selectedConnection = $event"
      @update:selected-agents="selectedAgents = $event"
      @update:selected-groups="onGroupsChange"
      @update:selected-severities="onSeveritiesChange"
      @update:date-from="dateFrom = $event"
      @update:date-to="dateTo = $event"
      @connection-change="onConnectionChange"
      @build="buildTimeline"
    />

    <div v-if="errorMessage" class="status-banner status-error">{{ errorMessage }}</div>
    <div v-if="warningMessage" class="status-banner status-warning">{{ warningMessage }}</div>
    <div v-if="(loading || refreshingCache) && hasBuilt" class="status-banner status-progress">{{ loadingMessage || 'Cargando más registros…' }}</div>

    <div v-if="!hasBuilt" class="card timeline-empty-card">
      <p v-if="loading || refreshingCache">{{ loadingMessage || 'Preparando historial de vulnerabilidades…' }}</p>
      <template v-else>
        <h3>Sin datos para mostrar</h3>
        <p>Selecciona una conexión y presiona «Generar Vista».</p>
      </template>
    </div>

    <div v-else-if="timelineSlots.length === 0 && timelineRows.length === 0" class="card timeline-empty-card">
      <h3>No hay actividad histórica en el período seleccionado</h3>
      <p>Amplía el rango de fechas e inténtalo nuevamente.</p>
      <button v-if="hasMore" type="button" class="btn timeline-load-more" :disabled="loading" @click="loadNextChunk">
        {{ loading ? (loadingMessage || 'Cargando…') : 'Cargar siguientes 10 páginas' }}
      </button>
    </div>

    <template v-else>
      <TimelineKpiStrip
        :has-built="hasBuilt"
        :painted-count="paintedCount"
        :latest-snap="latestSnap"
      />
      <p class="timeline-load-summary">{{ loadedCount.toLocaleString('es-CL') }} de {{ totalCount.toLocaleString('es-CL') }} vulnerabilidades cargadas en esta conexión.</p>
      <button v-if="hasMore" type="button" class="btn timeline-load-more" :disabled="loading" @click="loadNextChunk">
        {{ loading ? (loadingMessage || 'Cargando…') : 'Cargar siguientes 10 páginas' }}
      </button>
      <div v-if="timelineRows.length" class="timeline-row-pager">
        <span>Mostrando {{ rowStart + 1 }}–{{ rowEnd }} de {{ timelineRows.length }} registros</span>
        <button type="button" class="btn" :disabled="timelinePage <= 1" @click="timelinePage--">Anterior</button>
        <span>Página {{ timelinePage }} de {{ timelinePageCount }}</span>
        <button type="button" class="btn" :disabled="timelinePage >= timelinePageCount" @click="timelinePage++">Siguiente</button>
      </div>
      <TimelineGanttView
        :all-slots="timelineSlots"
        :visible-slots="visibleSlots"
        :items="visibleTimelineRows"
        :year="displayYear"
        :year-label="yearLabel"
        @open-slot="openSlot"
        @select-cell="openCell"
      />
    </template>

    <TimelineDetailModal
      :show="modalOpen"
      :event-data="selectedEvent"
      @close="modalOpen = false"
    />
  </section>
</template>

<script setup>
import { computed, ref, watch } from 'vue'
import useTimelineData from '../timeline/useTimelineData'
import TimelineFilters from '../timeline/components/TimelineFilters.vue'
import TimelineKpiStrip from '../timeline/components/TimelineKpiStrip.vue'
import TimelineDetailModal from '../timeline/components/TimelineDetailModal.vue'
import TimelineGanttView from '../timeline/components/TimelineCanvas.vue'
import timelineService from '../../../application/services/timelineService'

const props = defineProps({
  connections: { type: Array, required: true }
})

const selectedConnection = ref('')
const selectedAgents = ref([])
const selectedGroups = ref([])
const selectedSeverities = ref([])
const agentOptions = ref([])
const groupOptions = ref([])
const severityOptions = ref([])
const optionsLoadedFor = ref('')
const today = new Date()
const todayInput = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`
const dateFrom = ref(`${today.getFullYear()}-01-01`)
const dateTo = ref(todayInput)
const modalOpen = ref(false)
const selectedEvent = ref(null)
const timelinePage = ref(1)
const ROWS_PER_PAGE = 500
const refreshingCache = ref(false)

const {
  loading,
  loadingMessage,
  hasBuilt,
  allSlots: timelineSlots,
  paintedCount,
  latestSnap,
  errorMessage,
  warningMessage,
  filteredVulnsData,
  build,
  invalidateCache,
  loadMore,
  hasMore,
  loadedCount,
  totalCount
} = useTimelineData({
  selectedConnection,
  selectedGroups,
  selectedSeverities,
  selectedAgents,
  dateFrom,
  dateTo,
  getConnectionName: () => props.connections.find(
    connection => String(connection.id) === String(selectedConnection.value)
  )?.name || ''
})

const displayYear = computed(() => {
  return Number(dateFrom.value.slice(0, 4)) || new Date().getFullYear()
})

const visibleSlots = computed(() => timelineSlots.value.slice(-30))

const getTimelineEvents = vuln => {
  const history = vuln.historySorted || []
  const events = history.flatMap(item => {
    const ms = new Date(item.timestamp).getTime()
    const isTimelineAction = ['REOPENED', 'RESOLVED'].includes(item.action)
    return ms >= Date.UTC(2000, 0, 1) && ms <= Date.now() + 86400000 && isTimelineAction
      ? [{ ms, action: item.action, at: item.timestamp, estimated: false }]
      : []
  })

  const historicalDetection = history.find(item => item.action === 'DETECTED')?.timestamp
  const firstSeen = vuln.first_seen || historicalDetection || vuln.detected_at
  const firstSeenMs = new Date(firstSeen).getTime()
  if (firstSeenMs >= Date.UTC(2000, 0, 1) && firstSeenMs <= Date.now() + 86400000) {
    events.push({ ms: firstSeenMs, action: 'DETECTED', at: firstSeen, estimated: false })
  }

  if (vuln.status === 'RESOLVED' && !events.some(event => event.action === 'RESOLVED')) {
    const lastSeenMs = new Date(vuln.last_seen).getTime()
    if (Number.isFinite(lastSeenMs) && lastSeenMs >= Date.UTC(2000, 0, 1)) {
      events.push({ ms: lastSeenMs, action: 'RESOLVED_ESTIMATED', at: vuln.last_seen, estimated: true })
    }
  }
  return events.sort((a, b) => a.ms - b.ms)
}

const formatEventDate = value => new Intl.DateTimeFormat('es-CL', {
  dateStyle: 'short', timeStyle: 'medium'
}).format(new Date(value))

const labelForState = (state) => {
  if (state === 'detected') return 'PENDIENTE'
  if (state === 'reopened') return 'ACTIVO'
  return 'RESUELTO'
}

const createTimelineRow = (vuln, yearStart, yearEnd) => {
  const events = getTimelineEvents(vuln)
  if (!events.length || yearStart > yearEnd) return null
  const sourceSyncMs = new Date(vuln.connection_sync_at).getTime()
  const lastSeenMs = new Date(vuln.last_seen).getTime()
  const fallbackEndMs = vuln.status === 'ACTIVE' ? lastSeenMs : (events.at(-1)?.ms || lastSeenMs)
  const observedEndMs = Number.isFinite(sourceSyncMs) ? sourceSyncMs : fallbackEndMs
  const rangeEndMs = Math.min(yearEnd, Number.isFinite(observedEndMs) ? observedEndMs : yearEnd)
  if (rangeEndMs < yearStart) return null
  const yearDuration = yearEnd - yearStart
  let state = null
  let stateAction = null
  let cursor = yearStart
  const spans = []
  const markers = []
  const stateFor = (action) => {
    if (action === 'DETECTED') return 'detected'
    if (action === 'REOPENED') return 'reopened'
    return 'resolved'
  }
  const addStateSpan = (spanState, action, startMs, endMs) => {
    spans.push({
      state: spanState,
      left: ((startMs - yearStart) / yearDuration) * 100,
      width: ((endMs - startMs) / yearDuration) * 100,
      startMs,
      endMs,
      details: [{
        ...vuln,
        status: spanState === 'resolved' ? 'RESOLVED' : 'ACTIVE',
        timeline_event_at: new Date(startMs).toISOString(),
        timeline_event_label: action || spanState.toUpperCase()
      }]
    })
  }

  events.forEach(event => {
    if (event.ms < yearStart) {
      state = stateFor(event.action)
      stateAction = event.action
      return
    }
    if (event.ms > rangeEndMs) return
    if (state && event.ms > cursor) {
      addStateSpan(state, stateAction, cursor, event.ms)
    }
    state = stateFor(event.action)
    stateAction = event.action
    cursor = event.ms
    markers.push({
      ...event,
      left: ((event.ms - yearStart) / yearDuration) * 100,
      dateLabel: formatEventDate(event.at),
      label: labelForState(stateFor(event.action)),
      details: [{
        ...vuln,
        status: state === 'resolved' ? 'RESOLVED' : 'ACTIVE',
        timeline_event_at: event.at,
        timeline_event_label: event.estimated ? 'RESOLVED_ESTIMATED' : event.action
      }]
    })
  })
  if (state && cursor < rangeEndMs) {
    addStateSpan(state, stateAction, cursor, rangeEndMs)
  }
  if (!spans.length && !markers.length) return null

  return {
    key: vuln.id ?? `${vuln.connection_id}:${vuln.agent_id}:${vuln.package_name}:${vuln.package_version}:${vuln.cve_id}`,
    cve: vuln.cve_id || 'CVE desconocida',
    severity: vuln.severity || 'UNKNOWN',
    os: vuln.os_full || [vuln.os_platform, vuln.os_version].filter(Boolean).join(' ') || vuln.package_name || vuln.agent_name || 'N/A',
    stateSpans: spans,
    eventMarkers: markers
  }
}

const timelineRows = computed(() => {
  const year = displayYear.value
  const yearStart = new Date(year, 0, 1).getTime()
  const yearEnd = year === new Date().getFullYear()
    ? Date.now()
    : new Date(year, 11, 31, 23, 59, 59, 999).getTime()
  return filteredVulnsData.value
    .map(vuln => createTimelineRow(vuln, yearStart, yearEnd))
    .filter(Boolean)
    .sort((a, b) => a.cve.localeCompare(b.cve) || String(a.key).localeCompare(String(b.key)))
})

const timelinePageCount = computed(() => Math.max(1, Math.ceil(timelineRows.value.length / ROWS_PER_PAGE)))
const rowStart = computed(() => (timelinePage.value - 1) * ROWS_PER_PAGE)
const rowEnd = computed(() => Math.min(rowStart.value + ROWS_PER_PAGE, timelineRows.value.length))
const visibleTimelineRows = computed(() => timelineRows.value.slice(rowStart.value, rowEnd.value))
watch(timelinePage, async page => {
  const loadedPages = Math.ceil(timelineRows.value.length / ROWS_PER_PAGE)
  if (hasMore.value && !loading.value && page >= Math.max(5, loadedPages - 5)) {
    await loadNextChunk()
  }
})

const loadNextChunk = async () => {
  try {
    await loadMore()
  } catch (error) {
    errorMessage.value = error.message || 'No se pudo cargar el siguiente bloque.'
  }
}

const yearLabel = computed(() => {
  return String(displayYear.value)
})

const onConnectionChange = async () => {
  selectedAgents.value = []
  selectedGroups.value = []
  selectedSeverities.value = []
  agentOptions.value = []
  groupOptions.value = []
  severityOptions.value = []
  optionsLoadedFor.value = ''
  errorMessage.value = ''
  warningMessage.value = ''
  invalidateCache()
  if (selectedConnection.value) {
    try {
      const options = await timelineService.getOptions(selectedConnection.value)
      agentOptions.value = options.data.agents || []
      groupOptions.value = options.data.groups || []
      severityOptions.value = options.data.severities || []
      optionsLoadedFor.value = String(selectedConnection.value)
    } catch (error) {
      errorMessage.value = error.message || 'No se pudieron cargar los grupos disponibles.'
    }
  }
}

const onGroupsChange = groupIds => {
  selectedGroups.value = groupIds
  timelinePage.value = 1
  invalidateCache()
}

const onSeveritiesChange = severities => {
  selectedSeverities.value = severities
  timelinePage.value = 1
  invalidateCache()
}

const buildTimeline = async () => {
  if (!selectedConnection.value) return
  try {
    timelinePage.value = 1
    let cacheUpdating = false
    if (localStorage.getItem('role') === 'admin') {
      refreshingCache.value = true
      const refresh = await timelineService.refreshCache(selectedConnection.value)
      cacheUpdating = refresh.data.status === 'started' || refresh.data.status === 'running'
      refreshingCache.value = false
    }
    await build()
    if (optionsLoadedFor.value !== String(selectedConnection.value)) {
      const options = await timelineService.getOptions(selectedConnection.value)
      agentOptions.value = options.data.agents || []
      groupOptions.value = options.data.groups || []
      severityOptions.value = options.data.severities || []
      optionsLoadedFor.value = String(selectedConnection.value)
    }
    if (cacheUpdating) warningMessage.value = 'Verificación de Wazuh y actualización de la caché en segundo plano; la vista carga por bloques desde la base de datos.'
  } catch (error) {
    errorMessage.value = error.message || 'No se pudo preparar la línea de tiempo.'
  } finally {
    refreshingCache.value = false
  }
}

const openSlot = slot => {
  selectedEvent.value = { cardLabel: slot.cardLabel, details: slot.details || [] }
  modalOpen.value = true
}

const openCell = ({ item, span, event } = {}) => {
  if (!item || (!span && !event)) return
  if (event) {
    selectedEvent.value = {
      cardLabel: `${item.cve} · ${event.label} · ${event.dateLabel}`,
      details: event.details || []
    }
    modalOpen.value = true
    return
  }
  const stateLabel = labelForState(span.state)
  selectedEvent.value = {
    cardLabel: `${item.cve} · ${stateLabel} · ${formatEventDate(span.startMs)} – ${formatEventDate(span.endMs)}`,
    details: span.details || []
  }
  modalOpen.value = true
}

const refresh = async () => {
  if (!selectedConnection.value) return
  const shouldRebuild = hasBuilt.value
  invalidateCache()
  await onConnectionChange()
  if (shouldRebuild && !errorMessage.value) await buildTimeline()
}

defineExpose({ refresh })
</script>

<style scoped>
.timeline-integration {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
  margin: 1.5rem 0;
}

.timeline-section-heading {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

.section-title {
  margin: 0;
  color: var(--text-main);
  font-size: 1.15rem;
  font-weight: 700;
}

.section-subtitle {
  margin: 0.25rem 0 0;
  color: var(--text-muted);
  font-size: 0.85rem;
}

.timeline-empty-card {
  min-height: 180px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
  text-align: center;
  color: var(--text-muted);
}

.timeline-row-pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 0.65rem;
  color: var(--text-muted);
  font-size: 0.85rem;
}

.timeline-load-summary {
  margin: 0;
  color: var(--text-muted);
  font-size: 0.82rem;
}

.timeline-load-more {
  align-self: flex-start;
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

.status-progress {
  color: var(--primary);
  background: var(--bg-panel);
}
</style>
