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
      :vuln-options="vulnOptions"
      :selected-connection="selectedConnection"
      :selected-agents="selectedAgents"
      :selected-vulns="selectedVulns"
      :date-from="dateFrom"
      :date-to="dateTo"
      :loading="loading || refreshingCache"
      @update:selected-connection="selectedConnection = $event"
      @update:selected-agents="selectedAgents = $event"
      @update:selected-vulns="selectedVulns = $event"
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
        :active-zoom="activeZoom"
        :can-move-left="canMoveLeft"
        :can-move-right="canMoveRight"
        :can-zoom-in="canZoomIn"
        :can-zoom-out="canZoomOut"
        @move-left="moveLeft"
        @move-right="moveRight"
        @zoom-in="zoomIn"
        @zoom-out="zoomOut"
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
import useTimelineNavigation from '../timeline/useTimelineNavigation'
import TimelineFilters from '../timeline/components/TimelineFilters.vue'
import TimelineKpiStrip from '../timeline/components/TimelineKpiStrip.vue'
import TimelineDetailModal from '../timeline/components/TimelineDetailModal.vue'
import TimelineGanttView from '../timeline/components/TimelineCanvas.vue'
import { fmtYear } from '../timeline/timelineFormatters'
import timelineService from '../../../application/services/timelineService'

const props = defineProps({
  connections: { type: Array, required: true }
})

const selectedConnection = ref('')
const selectedAgents = ref([])
const selectedVulns = ref([])
const agentOptions = ref([])
const vulnOptions = ref([])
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
  selectedAgents,
  selectedVulns,
  dateFrom,
  dateTo,
  getConnectionName: () => props.connections.find(
    connection => String(connection.id) === String(selectedConnection.value)
  )?.name || ''
})

const navigation = useTimelineNavigation(() => timelineSlots.value.length)
const {
  activeZoom,
  visibleCount,
  viewStartIndex,
  canMoveLeft,
  canMoveRight,
  canZoomIn,
  canZoomOut,
  moveLeft,
  moveRight,
  zoomIn,
  zoomOut,
  setZoomLevel,
  normalizeViewIndex
} = navigation

const displayYear = computed(() => {
  return Number(dateFrom.value.slice(0, 4)) || new Date().getFullYear()
})

const visibleSlots = computed(() => timelineSlots.value.slice(
  viewStartIndex.value,
  viewStartIndex.value + visibleCount.value
))

watch(timelineSlots, normalizeViewIndex)

const getTimelineEvents = vuln => {
  const events = []
  const firstSeenMs = new Date(vuln.first_seen || vuln.detected_at).getTime()
  if (firstSeenMs >= Date.UTC(2000, 0, 1) && firstSeenMs <= Date.now() + 86400000) {
    events.push({ ms: firstSeenMs, action: 'DETECTED' })
  }

  vuln.historySorted.forEach(item => {
    const ms = new Date(item.timestamp).getTime()
    const isTimelineAction = ['DETECTED', 'REOPENED', 'RESOLVED'].includes(item.action)
    if (ms >= Date.UTC(2000, 0, 1) && ms <= Date.now() + 86400000 && isTimelineAction) {
      events.push({ ms, action: item.action })
    }
  })

  return events.sort((a, b) => a.ms - b.ms)
}

const getActiveIntervals = (vuln, events, yearEnd) => {
  let activeFrom = null
  const intervals = []

  events.forEach(event => {
    if (['DETECTED', 'REOPENED'].includes(event.action) && activeFrom === null) {
      activeFrom = event.ms
    } else if (event.action === 'RESOLVED' && activeFrom !== null) {
      intervals.push({ start: activeFrom, end: event.ms })
      activeFrom = null
    }
  })

  const hasResolution = events.some(event => event.action === 'RESOLVED')
  if (activeFrom !== null && vuln.status === 'RESOLVED' && !hasResolution) {
    const lastSeenMs = new Date(vuln.last_seen).getTime()
    if (!Number.isNaN(lastSeenMs) && lastSeenMs >= activeFrom) {
      intervals.push({ start: activeFrom, end: lastSeenMs })
    }
    activeFrom = null
  }

  if (activeFrom !== null) intervals.push({ start: activeFrom, end: yearEnd })
  return intervals
}

const getActiveMonthIndices = (months, intervals) => months
  .map((month, index) => ({
    index,
    active: intervals.some(interval => interval.start <= month.end && interval.end >= month.start)
  }))
  .filter(month => month.active)
  .map(month => month.index)

const groupConsecutiveMonths = activeMonths => {
  const spans = []
  activeMonths.forEach(month => {
    const previous = spans[spans.length - 1]
    if (previous && previous.endMonth === month - 1) {
      previous.endMonth = month
    } else {
      spans.push({ startMonth: month, endMonth: month, details: [] })
    }
  })
  return spans
}

const attachSpanDetails = (spans, months, events, vuln) => {
  spans.forEach(span => {
    const spanStart = months[span.startMonth].start
    const spanEnd = months[span.endMonth].end
    const relevantEvents = events.filter(event => event.ms >= spanStart && event.ms <= spanEnd)
    const resolved = relevantEvents.filter(event => event.action === 'RESOLVED').at(-1)
    const activeAgain = relevantEvents
      .filter(event => ['DETECTED', 'REOPENED'].includes(event.action))
      .at(-1)
    const lastTransition = [resolved, activeAgain]
      .filter(Boolean)
      .sort((a, b) => a.ms - b.ms)
      .at(-1)

    span.details = [{
      ...vuln,
      status: resolved && (!activeAgain || resolved.ms > activeAgain.ms) ? 'RESOLVED' : 'ACTIVE',
      resolved_at: resolved?.ms ? new Date(resolved.ms).toISOString() : null,
      timeline_event_at: lastTransition ? new Date(lastTransition.ms).toISOString() : null,
      timeline_event_label: lastTransition?.action || null
    }]
  })
}

const createTimelineRow = (vuln, months, yearStart, yearEnd) => {
  const events = getTimelineEvents(vuln)
  const intervals = getActiveIntervals(vuln, events, yearEnd)
  const activeMonths = getActiveMonthIndices(months, intervals)
  if (!activeMonths.length || yearStart > yearEnd) return null

  const spans = groupConsecutiveMonths(activeMonths)
  attachSpanDetails(spans, months, events, vuln)

  return {
    key: vuln.id ?? `${vuln.connection_id}:${vuln.agent_id}:${vuln.package_name}:${vuln.package_version}:${vuln.cve_id}`,
    cve: vuln.cve_id || 'CVE desconocida',
    severity: vuln.severity || 'UNKNOWN',
    os: vuln.os_full || [vuln.os_platform, vuln.os_version].filter(Boolean).join(' ') || vuln.package_name || vuln.agent_name || 'N/A',
    activeSpans: spans
  }
}

const timelineRows = computed(() => {
  const year = displayYear.value
  const yearStart = new Date(year, 0, 1).getTime()
  const yearEnd = year === new Date().getFullYear()
    ? Date.now()
    : new Date(year, 11, 31, 23, 59, 59, 999).getTime()
  const months = Array.from({ length: 12 }, (_, index) => ({
    start: new Date(year, index, 1).getTime(),
    end: new Date(year, index + 1, 0, 23, 59, 59, 999).getTime()
  }))

  return filteredVulnsData.value
    .map(vuln => createTimelineRow(vuln, months, yearStart, yearEnd))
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
  if (!timelineSlots.value.length) return String(displayYear.value)
  const years = timelineSlots.value.map(slot => fmtYear(slot.startMs))
  const lastYear = years[years.length - 1]
  return years[0] === lastYear ? years[0] : `${years[0]} - ${lastYear}`
})

const onConnectionChange = async () => {
  selectedAgents.value = []
  selectedVulns.value = []
  agentOptions.value = []
  vulnOptions.value = []
  errorMessage.value = ''
  warningMessage.value = ''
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
    const result = await build()
    const options = await timelineService.getOptions(selectedConnection.value)
    agentOptions.value = options.data.agents || []
    vulnOptions.value = options.data.vulnerabilities || []
    if (cacheUpdating) warningMessage.value = 'Verificación de Wazuh y actualización de la caché en segundo plano; la vista carga por bloques desde la base de datos.'
    setZoomLevel(result.initialZoom)
    normalizeViewIndex()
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

const openCell = ({ item, span } = {}) => {
  if (!item || !span) return
  selectedEvent.value = {
    cardLabel: `${item.cve} · ${new Date(displayYear.value, span.startMonth).toLocaleDateString('es-CL', { month: 'long', year: 'numeric' })}`,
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
