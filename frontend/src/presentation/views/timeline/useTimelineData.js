
import { computed, nextTick, ref, shallowRef, unref } from 'vue'
import timelineService from '../../../application/services/timelineService'
import { DAY_MS, HOUR_MS, alignHour, fmtDDMM, fmtHour, fmtYear } from './timelineFormatters'

const LIMIT = 500
const API_PAGES_PER_BATCH = 10
const RECORDS_PER_BATCH = LIMIT * API_PAGES_PER_BATCH
const PROCESS_BATCH_SIZE = 500
const yieldToBrowser = () => new Promise(resolve => setTimeout(resolve, 0))
const MIN_TIMELINE_MS = Date.UTC(2000, 0, 1)
const isValidTimelineTime = ms =>
  Number.isFinite(ms) && ms >= MIN_TIMELINE_MS && ms <= Date.now() + DAY_MS

const startOfLocalDay = ms => {
  const date = new Date(ms)
  date.setHours(0, 0, 0, 0)
  return date.getTime()
}

const rangeForDates = (dateFrom, dateTo, now) => ({
  start: new Date(`${dateFrom}T00:00:00`),
  end: new Date(`${dateTo}T23:59:59.999`)
})

const rangeForLegacyPeriod = (selectedPeriod, vulns, customDate, now) => {
  if (/^\d{4}$/.test(selectedPeriod)) {
    const year = Number(selectedPeriod)
    return { start: new Date(year, 0, 1), end: new Date(year, 11, 31, 23, 59, 59, 999) }
  }
  const days = { '24h': 1, '7d': 7, '30d': 30 }
  if (days[selectedPeriod]) return { start: new Date(now.getTime() - days[selectedPeriod] * DAY_MS), end: now }
  if (selectedPeriod === 'day') {
    return { start: new Date(`${customDate}T00:00:00`), end: new Date(`${customDate}T23:59:59.999`) }
  }
  if (selectedPeriod === 'all') {
    const timestamps = vulns.flatMap(vuln => [vuln.first_seen, ...(vuln.historySorted || vuln.history || []).map(item => item.timestamp)])
      .map(value => new Date(value).getTime()).filter(isValidTimelineTime)
    const earliest = timestamps.length ? Math.min(...timestamps) : Math.max(MIN_TIMELINE_MS, new Date(now.getFullYear(), 0, 1).getTime())
    return { start: new Date(earliest), end: now }
  }
  return { start: new Date(0), end: now }
}

const initialZoomForPeriod = period => ({ '7d': 2, '24h': 4, day: 5 })[period] || 0

const getPageProgress = (pageLength, dataLength, expectedTotal) => {
  if (pageLength === 0) return { done: true, truncated: false }
  if (expectedTotal !== null) {
    return { done: dataLength >= expectedTotal, truncated: false }
  }

  return {
    done: true,
    truncated: pageLength >= LIMIT
  }
}

const fetchVulnerabilityPages = async (connectionId, startSkip, groupIds, severities, onProgress) => {
  const data = []
  let skip = startSkip
  let expectedTotal = null
  let syncAt = null
  let truncatedWithoutTotal = false

  for (let pageIndex = 0; pageIndex < API_PAGES_PER_BATCH; pageIndex += 1) {
    const response = await timelineService.getPage(connectionId, skip, LIMIT, groupIds, severities)
    const body = response.data
    syncAt = body?.sync_at || syncAt
    let page = []
    if (Array.isArray(body)) page = body
    else if (Array.isArray(body?.items)) page = body.items
    const parsedTotal = Number(body?.total ?? response.headers?.['x-total-count'] ?? response.headers?.['X-Total-Count'])
    if (Number.isFinite(parsedTotal) && parsedTotal >= 0) expectedTotal = parsedTotal

    data.push(...page.map(item => syncAt ? { ...item, connection_sync_at: syncAt } : item))
    skip += page.length
    onProgress?.(skip, expectedTotal)

    const progress = getPageProgress(page.length, skip, expectedTotal)
    truncatedWithoutTotal = truncatedWithoutTotal || progress.truncated
    if (progress.done || page.length === 0) break
  }

  return {
    data,
    nextSkip: skip,
    total: expectedTotal,
    syncAt,
    done: expectedTotal !== null ? skip >= expectedTotal : data.length < API_PAGES_PER_BATCH * LIMIT,
    truncated: truncatedWithoutTotal
  }
}

export default function useTimelineData({
  selectedConnection,
  selectedGroups,
  selectedSeverities,
  selectedAgents,
  selectedVulns,
  dateFrom,
  dateTo,
  period,
  customDate,
  activeZoom,
  getConnectionName
} = {}) {
  const loading = ref(false)
  const loadingMessage = ref('')
  let isBuilding = false
  const hasBuilt = ref(false)
  const filteredVulnsData = shallowRef([])
  const changeEvents = ref([])
  const latestSnap = ref({ total: 0, pending: 0, resolved: 0 })
  const rangeStartMs = ref(0)
  const rangeEndMs = ref(0)
  const errorMessage = ref('')
  const warningMessage = ref('')
  const snapshotCache = ref(new Map())

  // Caché por conexión: la carga de opciones de filtros y la generación
  // de la vista reutilizan el mismo conjunto histórico.
  const connectionData = shallowRef([])
  const cachedConnectionId = ref(null)
  const hasConnectionCache = ref(false)
  const connectionDataTruncated = ref(false)
  const connectionDataTotal = ref(0)
  let nextSkip = 0
  let connectionDataDone = false
  const processedConnectionCount = ref(0)
  const inFlightLoads = new Map()

  const defaultZoom = { slotHours: 24, label: '1d' }

  const currentZoom = computed(() => {
    const val = unref(activeZoom)
    return (val && typeof val.slotHours === 'number') ? val : defaultZoom
  })

  const computeRange = () => {
    const now = new Date()
    if (!dateFrom || !dateTo) {
      return rangeForLegacyPeriod(String(period?.value || 'all'), filteredVulnsData.value, customDate?.value || '', now)
    }
    return rangeForDates(dateFrom.value, dateTo.value, now)
  }

  const getVulnerabilityStateAtTime = (vuln, ms) => {
    const firstSeenMs = new Date(vuln.first_seen).getTime()
    const hasUsableFirstSeen = isValidTimelineTime(firstSeenMs)
    const firstDetection = vuln.historySorted.find(
      item => ['DETECTED', 'REOPENED'].includes(item.action)
    )
    const firstDetectionMs = firstDetection ? new Date(firstDetection.timestamp).getTime() : Number.NaN
    const hasUsableDetectionHistory = isValidTimelineTime(firstDetectionMs)

    if ((!hasUsableFirstSeen && (!hasUsableDetectionHistory || firstDetectionMs > ms)) || (hasUsableFirstSeen && firstSeenMs > ms)) {
      return null
    }

    let state = 'ACTIVE'
    let resolvedAt = null

    for (const historyItem of vuln.historySorted) {
      const historyMs = new Date(historyItem.timestamp).getTime()

      if (Number.isNaN(historyMs) || historyMs > ms) {
        break
      }

      if (historyItem.action === 'RESOLVED') {
        state = 'RESOLVED'
        resolvedAt = historyItem.timestamp
      } else if (['DETECTED', 'REOPENED'].includes(historyItem.action)) {
        state = 'ACTIVE'
        resolvedAt = null
      }
    }

    // Registros antiguos pueden tener status RESOLVED pero no una entrada
    // histórica de resolución. last_seen permite acotar el último período
    // observado, aunque no reconstruye la hora exacta de resolución.
    const hasResolutionHistory = vuln.historySorted.some(
      historyItem => historyItem.action === 'RESOLVED'
    )
    if (!hasResolutionHistory && vuln.status === 'RESOLVED') {
      const lastSeenMs = new Date(vuln.last_seen).getTime()
      if (!Number.isNaN(lastSeenMs) && lastSeenMs <= ms) {
        state = 'RESOLVED'
      }
    }

    return { state, resolvedAt }
  }

  const buildSnapshotDetails = (vulns, ms) => {
    const details = []

    vulns.forEach(vuln => {
      const vulnState = getVulnerabilityStateAtTime(vuln, ms)

      if (!vulnState) return

      details.push({
        ...vuln,
        status: vulnState.state,
        resolved_at: vulnState.resolvedAt,
        connection_name: vuln.connection_name || getConnectionName?.() || ''
      })
    })

    return details
  }

  const snapshotAt = ms => {
    if (snapshotCache.value.has(ms)) {
      return snapshotCache.value.get(ms)
    }

    const details = buildSnapshotDetails(filteredVulnsData.value, ms)

    let pending = 0
    let resolved = 0

    details.forEach(vuln => {
      if (vuln.status === 'ACTIVE') {
        pending += 1
      } else {
        resolved += 1
      }
    })

    const snapshot = {
      total: details.length,
      pending,
      resolved,
      details
    }

    snapshotCache.value.set(ms, snapshot)

    return snapshot
  }

  const snapshotAtAsync = async ms => {
    if (snapshotCache.value.has(ms)) return snapshotCache.value.get(ms)
    const details = []
    const vulns = filteredVulnsData.value
    for (let start = 0; start < vulns.length; start += PROCESS_BATCH_SIZE) {
      const chunk = vulns.slice(start, start + PROCESS_BATCH_SIZE)
      details.push(...buildSnapshotDetails(chunk, ms))
      if (start + PROCESS_BATCH_SIZE < vulns.length) {
        loadingMessage.value = `Calculando estado: ${Math.min(start + PROCESS_BATCH_SIZE, vulns.length).toLocaleString('es-CL')} de ${vulns.length.toLocaleString('es-CL')}…`
        await yieldToBrowser()
      }
    }
    const pending = details.filter(vuln => vuln.status === 'ACTIVE').length
    const snapshot = {
      total: details.length,
      pending,
      resolved: details.length - pending,
      details
    }
    snapshotCache.value.set(ms, snapshot)
    return snapshot
  }

  const getSlotType = summary => {
    if (summary.hasDetection && summary.hasResolution) return 'mixed'
    if (summary.hasDetection) return 'detection'
    if (summary.hasResolution) return 'resolution'

    return 'none'
  }

  const buildEventBuckets = (events, baseStartMs, rangeEndMs, slotMs) => {
    const buckets = new Map()
    for (const event of events) {
      if (event.ms < baseStartMs || event.ms > rangeEndMs) continue
      const index = Math.floor((event.ms - baseStartMs) / slotMs)
      if (!buckets.has(index)) {
        buckets.set(index, { events: [], hasDetection: false, hasResolution: false })
      }
      const bucket = buckets.get(index)
      bucket.events.push(event)
      if (event.kind === 'detection') bucket.hasDetection = true
      if (event.kind === 'resolution') bucket.hasResolution = true
    }
    return buckets
  }

  const allSlots = computed(() => {
    if (
      !hasBuilt.value ||
      !rangeStartMs.value ||
      !rangeEndMs.value
    ) {
      return []
    }

    const slots = []
    const slotHours = currentZoom.value.slotHours
    const slotMs = slotHours * HOUR_MS
    const isDayGranularity = slotHours >= 24

    const baseStartMs = isDayGranularity
      ? startOfLocalDay(rangeStartMs.value)
      : rangeStartMs.value

    // Solo recorremos intervalos con eventos. Una fecha histórica corrupta
    // no debe obligar a iterar cientos de miles de días vacíos.
    const buckets = buildEventBuckets(changeEvents.value, baseStartMs, rangeEndMs.value, slotMs)

    const orderedBuckets = [...buckets.entries()].sort((a, b) => a[0] - b[0])
    for (const [index, summary] of orderedBuckets) {
      const startMs = baseStartMs + index * slotMs
      const endMs = Math.min(
        rangeEndMs.value,
        startMs + slotMs - 1
      )
      const detailsByVulnerability = new Map()
      summary.events.sort((a, b) => a.ms - b.ms).forEach(event => {
        const vuln = event.vulnerability
        const key = vuln.id ?? `${vuln.connection_id}:${vuln.agent_id}:${vuln.cve_id}:${vuln.package_name}`
        if (detailsByVulnerability.has(key)) return
        const state = getVulnerabilityStateAtTime(vuln, endMs)
        if (!state) return
        detailsByVulnerability.set(key, {
          ...vuln,
          status: state.state,
          resolved_at: state.resolvedAt,
          timeline_event_at: event.at,
          timeline_event_label: event.label,
          timeline_event_source: event.source
        })
      })
      const details = [...detailsByVulnerability.values()]
      const painted = summary.hasDetection || summary.hasResolution
      slots.push({
        startMs,
        endMs,
        painted,
        type: getSlotType(summary),
        total: details.length,
        pending: details.filter(v => v.status === 'ACTIVE').length,
        resolved: details.filter(v => v.status === 'RESOLVED').length,
        details,
        tickLabel: slotHours >= 24 ? fmtDDMM(startMs) : fmtHour(startMs),
        cardLabel: slotHours >= 24
          ? `${fmtDDMM(startMs)} ${fmtYear(startMs)}`
          : `${fmtDDMM(startMs)} ${fmtHour(startMs)}`
      })
    }

    return slots
  })

  const paintedCount = computed(() =>
    allSlots.value.filter(slot => slot.painted).length
  )

  const invalidateCache = () => {
    connectionData.value = []
    cachedConnectionId.value = null
    hasConnectionCache.value = false
    connectionDataTruncated.value = false
    connectionDataTotal.value = 0
    nextSkip = 0
    connectionDataDone = false
    processedConnectionCount.value = 0
    snapshotCache.value.clear()
    hasBuilt.value = false
  }

  const fetchConnectionVulns = async ({ force = false, next = false } = {}) => {
    const connectionId = selectedConnection.value
    const connectionKey = `${connectionId}|${(selectedGroups?.value || []).map(String).sort().join(',')}|${(selectedSeverities?.value || []).slice().sort().join(',')}`

    if (!connectionId) return []

    if (
      !force && !next &&
      hasConnectionCache.value &&
      String(cachedConnectionId.value) === connectionKey
    ) {
      return connectionData.value
    }

    if (next && connectionDataDone) return connectionData.value
    if (force) {
      connectionData.value = []
      nextSkip = 0
      connectionDataDone = false
      connectionDataTotal.value = 0
      hasConnectionCache.value = false
    }

    if (inFlightLoads.has(connectionKey)) return inFlightLoads.get(connectionKey)

    loading.value = true
    const loadPromise = (async () => {
      try {
        const groupIds = selectedGroups?.value || []
        const severities = selectedSeverities?.value || []
        const { data, nextSkip: pageSkip, total, done, truncated } = await fetchVulnerabilityPages(connectionId, nextSkip, groupIds, severities, (loaded, total) => {
          loadingMessage.value = total
            ? `Descargando ${loaded.toLocaleString('es-CL')} de ${total.toLocaleString('es-CL')} vulnerabilidades…`
            : `Descargando ${loaded.toLocaleString('es-CL')} vulnerabilidades…`
        })
        const currentKey = `${selectedConnection.value}|${(selectedGroups?.value || []).map(String).sort().join(',')}|${(selectedSeverities?.value || []).slice().sort().join(',')}`
        if (currentKey === connectionKey) {
          connectionData.value = [...connectionData.value, ...data]
          cachedConnectionId.value = connectionKey
          hasConnectionCache.value = true
          connectionDataTruncated.value = truncated
          connectionDataTotal.value = total || connectionData.value.length
          nextSkip = pageSkip
          connectionDataDone = done
          if (truncated) {
            warningMessage.value = `Se alcanzaron ${LIMIT} registros. El análisis puede estar truncado.`
          }
        }
        return connectionData.value
      } finally {
        inFlightLoads.delete(connectionKey)
        loading.value = isBuilding || inFlightLoads.size > 0
        if (!loading.value) loadingMessage.value = ''
      }
    })()
    inFlightLoads.set(connectionKey, loadPromise)
    return loadPromise
  }

  const resetBuildState = () => {
    loading.value = true
    loadingMessage.value = 'Preparando el análisis…'
    hasBuilt.value = false
    errorMessage.value = ''
    warningMessage.value = ''
    changeEvents.value = []
    filteredVulnsData.value = []
    snapshotCache.value.clear()
  }

  const filterVulnerabilities = data => data.filter(vuln => {
    const byAgent =
      selectedAgents.value.length === 0 ||
      selectedAgents.value.includes(vuln.agent_name)

    const selectedVulnIds = selectedVulns?.value || []
    const byVuln =
      selectedVulnIds.length === 0 ||
      selectedVulnIds.includes(vuln.cve_id)

    return byAgent && byVuln
  })

  const processVulnerabilities = async vulns => {
    const processed = []
    for (let start = 0; start < vulns.length; start += PROCESS_BATCH_SIZE) {
      const end = Math.min(start + PROCESS_BATCH_SIZE, vulns.length)
      processed.push(...vulns.slice(start, end).map(vuln => {
        const { history, ...record } = vuln
        return {
          ...record,
          historySorted: [...(history || [])]
            .filter(item => isValidTimelineTime(new Date(item.timestamp).getTime()))
            .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
        }
      }))
      loadingMessage.value = `Preparando historial: ${end.toLocaleString('es-CL')} de ${vulns.length.toLocaleString('es-CL')}…`
      if (end < vulns.length) await yieldToBrowser()
    }
    return processed
  }

  const buildChangeEvents = async vulns => {
    const events = []

    for (let index = 0; index < vulns.length; index += 1) {
      const vuln = vulns[index]
      const firstSeenMs = new Date(vuln.first_seen).getTime()

      if (
        isValidTimelineTime(firstSeenMs) &&
        firstSeenMs >= rangeStartMs.value &&
        firstSeenMs <= rangeEndMs.value
      ) {
        events.push({
          ms: firstSeenMs,
          kind: 'detection',
          vulnerability: vuln,
          at: vuln.first_seen,
          label: 'DETECTED_APP',
          source: 'first_seen'
        })
      }

      vuln.historySorted.forEach(historyItem => {
        const historyMs = new Date(historyItem.timestamp).getTime()

        if (
          !isValidTimelineTime(historyMs) ||
          historyMs < rangeStartMs.value ||
          historyMs > rangeEndMs.value
        ) {
          return
        }

        if (['DETECTED', 'REOPENED'].includes(historyItem.action)) {
          events.push({
            ms: historyMs,
            kind: 'detection',
            vulnerability: vuln,
            at: historyItem.timestamp,
            label: historyItem.action,
            source: 'history'
          })
        } else if (historyItem.action === 'RESOLVED') {
          events.push({
            ms: historyMs,
            kind: 'resolution',
            vulnerability: vuln,
            at: historyItem.timestamp,
            label: historyItem.action,
            source: 'history'
          })
        }
      })
      if ((index + 1) % PROCESS_BATCH_SIZE === 0) {
        loadingMessage.value = `Construyendo eventos: ${(index + 1).toLocaleString('es-CL')} de ${vulns.length.toLocaleString('es-CL')}…`
        if (index + 1 < vulns.length) await yieldToBrowser()
      }
    }

    return events
  }

  const finalizeBuild = async (events, cachedSnapshot = null) => {
    changeEvents.value = [...events].sort((a, b) => a.ms - b.ms)
    latestSnap.value = cachedSnapshot || await snapshotAtAsync(rangeEndMs.value)
    hasBuilt.value = true

    return {
      initialZoom: initialZoomForPeriod(String(period?.value || ''))
    }
  }

  const build = async () => {
    if (!selectedConnection.value) {
      return { initialZoom: 0 }
    }

    isBuilding = true
    resetBuildState()

    try {
      loadingMessage.value = 'Procesando vulnerabilidades…'
      await nextTick()
      const data = await fetchConnectionVulns()
      processedConnectionCount.value = Math.min(data.length, RECORDS_PER_BATCH)
      const filteredVulns = filterVulnerabilities(data.slice(0, processedConnectionCount.value))

      filteredVulnsData.value = await processVulnerabilities(filteredVulns)

      const { start, end } =
        computeRange()

      rangeStartMs.value = alignHour(start.getTime())
      rangeEndMs.value = end.getTime()

      const events = await buildChangeEvents(filteredVulnsData.value)

      return await finalizeBuild(events)
    } catch (error) {
      errorMessage.value =
        'No se pudo generar la línea de tiempo. Intenta nuevamente.'

      throw error
    } finally {
      isBuilding = false
      loading.value = inFlightLoads.size > 0
      if (!loading.value) loadingMessage.value = ''
    }
  }

  const loadMore = async () => {
    if (!hasBuilt.value || loading.value || processedConnectionCount.value >= connectionData.value.length && connectionDataDone) return
    isBuilding = true
    loading.value = true
    try {
      if (processedConnectionCount.value >= connectionData.value.length && !connectionDataDone) {
        await fetchConnectionVulns({ next: true })
      }
      const chunkEnd = Math.min(processedConnectionCount.value + RECORDS_PER_BATCH, connectionData.value.length)
      const nextChunk = filterVulnerabilities(connectionData.value.slice(processedConnectionCount.value, chunkEnd))
      processedConnectionCount.value = chunkEnd
      if (!nextChunk.length && connectionDataDone) return
      const processed = await processVulnerabilities(nextChunk)
      filteredVulnsData.value = [...filteredVulnsData.value, ...processed]
      const events = await buildChangeEvents(processed)
      changeEvents.value = [...changeEvents.value, ...events].sort((a, b) => a.ms - b.ms)
      snapshotCache.value.clear()
      latestSnap.value = await snapshotAtAsync(rangeEndMs.value)
    } finally {
      isBuilding = false
      loading.value = inFlightLoads.size > 0
      if (!loading.value) loadingMessage.value = ''
    }
  }

  return {
    loading,
    loadingMessage,
    hasBuilt,
    allSlots,
    paintedCount,
    latestSnap,
    errorMessage,
    warningMessage,
    filteredVulnsData,
    build,
    fetchConnectionVulns,
    snapshotAt,
    invalidateCache,
    loadMore,
    hasMore: computed(() => processedConnectionCount.value < connectionData.value.length || hasConnectionCache.value && !connectionDataDone),
    loadedCount: processedConnectionCount,
    totalCount: connectionDataTotal
  }
}
