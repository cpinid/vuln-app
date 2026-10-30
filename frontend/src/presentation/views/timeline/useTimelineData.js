
import { computed, ref, unref } from 'vue'
import vulnService from '../../../application/services/vulnService'
import { DAY_MS, HOUR_MS, alignHour, fmtDDMM, fmtHour, fmtYear } from './timelineFormatters'

const LIMIT = 1000

const startOfLocalDay = ms => {
  const date = new Date(ms)
  date.setHours(0, 0, 0, 0)
  return date.getTime()
}

const initialZoomForPeriod = period => {
  if (period === '7d') return 2
  if (period === '24h') return 4
  if (period === 'day') return 5
  return 0
}

const rangeForPeriod = (selectedPeriod, vulns, customDate, now) => {
  if (/^\d{4}$/.test(selectedPeriod)) {
    const year = Number(selectedPeriod)
    return {
      start: new Date(year, 0, 1, 0, 0, 0, 0),
      end: new Date(year, 11, 31, 23, 59, 59, 999)
    }
  }

  const relativeDays = { '24h': 1, '7d': 7, '30d': 30 }
  if (relativeDays[selectedPeriod]) {
    return {
      start: new Date(now.getTime() - relativeDays[selectedPeriod] * DAY_MS),
      end: now
    }
  }

  if (selectedPeriod === 'day') {
    return {
      start: new Date(`${customDate}T00:00:00`),
      end: new Date(`${customDate}T23:59:59.999`)
    }
  }

  if (selectedPeriod === 'all') {
    const timestamps = vulns
      .map(vuln => new Date(vuln.first_seen).getTime())
      .filter(ms => !Number.isNaN(ms))
    const earliest = timestamps.length
      ? Math.min(...timestamps)
      : new Date(now.getFullYear(), 0, 1).getTime()
    return { start: new Date(earliest), end: now }
  }

  return { start: new Date(0), end: now }
}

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

const fetchVulnerabilityPages = async connectionId => {
  const data = []
  let skip = 0
  let expectedTotal = null
  let truncatedWithoutTotal = false

  while (true) {
    const response = await vulnService.getVulns({
      connectionId,
      skip,
      limit: LIMIT,
      include_history: true
    })
    const page = Array.isArray(response.data) ? response.data : []
    const totalHeader = response.headers?.['x-total-count'] ?? response.headers?.['X-Total-Count']
    const parsedTotal = Number(totalHeader)

    if (Number.isFinite(parsedTotal) && parsedTotal >= 0) expectedTotal = parsedTotal

    data.push(...page)
    skip += page.length

    const progress = getPageProgress(page.length, data.length, expectedTotal)
    truncatedWithoutTotal = truncatedWithoutTotal || progress.truncated
    if (progress.done) break
  }

  return {
    data,
    truncated: truncatedWithoutTotal || (expectedTotal !== null && data.length < expectedTotal)
  }
}

export default function useTimelineData({
  selectedConnection,
  selectedAgents,
  selectedVulns,
  period,
  customDate,
  activeZoom,
  getConnectionName
} = {}) {
  const loading = ref(false)
  const hasBuilt = ref(false)
  const filteredVulnsData = ref([])
  const changeEvents = ref([])
  const latestSnap = ref({ total: 0, pending: 0, resolved: 0 })
  const rangeStartMs = ref(0)
  const rangeEndMs = ref(0)
  const errorMessage = ref('')
  const warningMessage = ref('')
  const snapshotCache = ref(new Map())

  // Caché por conexión: la carga de opciones de filtros y la generación
  // de la vista reutilizan el mismo conjunto histórico.
  const connectionData = ref([])
  const cachedConnectionId = ref(null)
  const hasConnectionCache = ref(false)
  const connectionDataTruncated = ref(false)

  const defaultZoom = { slotHours: 24, label: '1d' }

  const currentZoom = computed(() => {
    const val = unref(activeZoom)
    return (val && typeof val.slotHours === 'number') ? val : defaultZoom
  })

  const computeRange = vulns => {
    const now = new Date()
    return rangeForPeriod(String(period.value), vulns, customDate.value, now)
  }

  const summarizeChanges = (startMs, endMs) => {
    let hasDetection = false
    let hasResolution = false

    for (const event of changeEvents.value) {
      if (event.ms < startMs) continue
      if (event.ms > endMs) break

      if (event.kind === 'detection') hasDetection = true
      if (event.kind === 'resolution') hasResolution = true

      if (hasDetection && hasResolution) break
    }

    return { hasDetection, hasResolution }
  }

  const getVulnerabilityStateAtTime = (vuln, ms) => {
    const firstSeenMs = new Date(vuln.first_seen).getTime()

    if (Number.isNaN(firstSeenMs) || firstSeenMs > ms) {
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

  const getTimelineEventInSlot = (vuln, startMs, endMs) => {
    const candidates = []
    const firstSeenMs = new Date(vuln.first_seen).getTime()

    if (
      !Number.isNaN(firstSeenMs) &&
      firstSeenMs >= startMs &&
      firstSeenMs <= endMs
    ) {
      candidates.push({
        at: vuln.first_seen,
        label: 'DETECTED_APP',
        source: 'first_seen'
      })
    }

    for (const historyItem of vuln.historySorted) {
      const historyMs = new Date(historyItem.timestamp).getTime()

      if (
        Number.isNaN(historyMs) ||
        historyMs < startMs ||
        historyMs > endMs
      ) {
        continue
      }

      if (['DETECTED', 'REOPENED', 'RESOLVED'].includes(historyItem.action)) {
        candidates.push({
          at: historyItem.timestamp,
          label: historyItem.action,
          source: 'history'
        })
      }
    }

    if (!candidates.length) return null

    candidates.sort(
      (a, b) => new Date(a.at).getTime() - new Date(b.at).getTime()
    )

    return candidates[0]
  }

  const getSlotType = summary => {
    if (summary.hasDetection && summary.hasResolution) return 'mixed'
    if (summary.hasDetection) return 'detection'
    if (summary.hasResolution) return 'resolution'

    return 'none'
  }

  const getSlotDetails = (snapshot, startMs, endMs) => {
    if (!snapshot) return []

    return snapshot.details
      .map(vuln => {
        const timelineEvent = getTimelineEventInSlot(vuln, startMs, endMs)

        return {
          ...vuln,
          timeline_event_at: timelineEvent?.at ?? null,
          timeline_event_label: timelineEvent?.label ?? null,
          timeline_event_source: timelineEvent?.source ?? null
        }
      })
      .filter(vuln => vuln.timeline_event_at !== null)
  }

  const createSlot = (startMs, endMs, summary, snapshot, slotHours) => {
    const painted = summary.hasDetection || summary.hasResolution
    const type = getSlotType(summary)
    const details = getSlotDetails(snapshot, startMs, endMs)

    return {
      startMs,
      endMs,
      painted,
      type,
      total: details.length,
      pending: details.filter(v => v.status === 'ACTIVE').length,
      resolved: details.filter(v => v.status === 'RESOLVED').length,
      details,
      tickLabel: slotHours >= 24
        ? fmtDDMM(startMs)
        : fmtHour(startMs),
      cardLabel: slotHours >= 24
        ? `${fmtDDMM(startMs)} ${fmtYear(startMs)}`
        : `${fmtDDMM(startMs)} ${fmtHour(startMs)}`
    }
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

    const totalSlotCount = Math.max(
      1,
      Math.ceil((rangeEndMs.value - baseStartMs + 1) / slotMs)
    )

    for (let index = 0; index < totalSlotCount; index++) {
      const startMs = baseStartMs + index * slotMs
      const endMs = Math.min(
        rangeEndMs.value,
        startMs + slotMs - 1
      )

      const summary = summarizeChanges(startMs, endMs)

      if (summary.hasDetection || summary.hasResolution) {
        slots.push(
          createSlot(
            startMs,
            endMs,
            summary,
            snapshotAt(endMs),
            slotHours
          )
        )
      }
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
    snapshotCache.value.clear()
    hasBuilt.value = false
  }

  const fetchConnectionVulns = async ({ force = false } = {}) => {
    const connectionId = selectedConnection.value

    if (!connectionId) return []

    if (
      !force &&
      hasConnectionCache.value &&
      String(cachedConnectionId.value) === String(connectionId)
    ) {
      if (connectionDataTruncated.value) {
        warningMessage.value =
          `Se alcanzaron ${LIMIT} registros. El análisis puede estar truncado.`
      }
      return connectionData.value
    }

    const { data, truncated } = await fetchVulnerabilityPages(connectionId)

    connectionData.value = data
    cachedConnectionId.value = connectionId
    hasConnectionCache.value = true
    connectionDataTruncated.value = truncated

    if (connectionDataTruncated.value) {
      warningMessage.value =
        `Se alcanzaron ${LIMIT} registros. El análisis puede estar truncado.`
    }

    return data
  }

  const resetBuildState = () => {
    loading.value = true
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

    const byVuln =
      selectedVulns.value.length === 0 ||
      selectedVulns.value.includes(vuln.cve_id)

    return byAgent && byVuln
  })

  const processVulnerabilities = vulns => vulns.map(vuln => ({
    ...vuln,
    historySorted: [...(vuln.history || [])].sort(
      (a, b) =>
        new Date(a.timestamp).getTime() -
        new Date(b.timestamp).getTime()
    )
  }))

  const buildChangeEvents = vulns => {
    const events = []

    vulns.forEach(vuln => {
      const firstSeenMs = new Date(vuln.first_seen).getTime()

      if (
        firstSeenMs >= rangeStartMs.value &&
        firstSeenMs <= rangeEndMs.value
      ) {
        events.push({
          ms: firstSeenMs,
          kind: 'detection'
        })
      }

      vuln.historySorted.forEach(historyItem => {
        const historyMs = new Date(historyItem.timestamp).getTime()

        if (
          historyMs < rangeStartMs.value ||
          historyMs > rangeEndMs.value
        ) {
          return
        }

        if (['DETECTED', 'REOPENED'].includes(historyItem.action)) {
          events.push({
            ms: historyMs,
            kind: 'detection'
          })
        } else if (historyItem.action === 'RESOLVED') {
          events.push({
            ms: historyMs,
            kind: 'resolution'
          })
        }
      })
    })

    return events
  }

  const finalizeBuild = events => {
    changeEvents.value = [...events].sort((a, b) => a.ms - b.ms)
    latestSnap.value = snapshotAt(rangeEndMs.value)
    hasBuilt.value = true

    return {
      initialZoom: initialZoomForPeriod(period.value)
    }
  }

  const build = async () => {
    if (!selectedConnection.value) {
      return { initialZoom: 0 }
    }

    resetBuildState()

    try {
      const data = await fetchConnectionVulns()
      const filteredVulns = filterVulnerabilities(data)

      filteredVulnsData.value =
        processVulnerabilities(filteredVulns)

      const { start, end } =
        computeRange(filteredVulnsData.value)

      rangeStartMs.value = alignHour(start.getTime())
      rangeEndMs.value = end.getTime()

      const events =
        buildChangeEvents(filteredVulnsData.value)

      return finalizeBuild(events)
    } catch (error) {
      errorMessage.value =
        'No se pudo generar la línea de tiempo. Intenta nuevamente.'

      throw error
    } finally {
      loading.value = false
    }
  }

  return {
    loading,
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
    invalidateCache
  }
}
