import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { ref } from 'vue'
import useTimelineData from '@/presentation/views/timeline/useTimelineData'
import vulnService from '@/application/services/vulnService'
import timelineService from '@/application/services/timelineService'

vi.mock('@/application/services/vulnService', () => ({
  default: {
    getVulns: vi.fn()
  }
}))

vi.mock('@/application/services/timelineService', () => ({
  default: { getPage: vi.fn() }
}))

describe('useTimelineData', () => {
  let mockVulnData
  let timeline
  let defaultProps

  // Fecha fija que coincide con las fechas de los mocks (marzo 2026)
  const MOCK_DATE = new Date('2026-03-08T18:00:00Z')

  beforeEach(() => {
    vi.clearAllMocks()
    timelineService.getPage.mockImplementation(async (connectionId, skip, limit) => {
      const response = await vulnService.getVulns({ connectionId, skip, limit, include_history: true })
      const total = response.headers?.['x-total-count'] ?? response.headers?.['X-Total-Count']
      return { data: { items: Array.isArray(response.data) ? response.data : [], total } }
    })
    vi.useFakeTimers()
    vi.setSystemTime(MOCK_DATE)

    mockVulnData = [
      {
        id: 1,
        agent_name: 'srv-01',
        cve_id: 'CVE-2023-1234',
        first_seen: '2026-03-07T10:00:00Z',
        last_seen: '2026-03-08T10:00:00Z',
        history: [
          { timestamp: '2026-03-07T12:00:00Z', action: 'DETECTED' },
          { timestamp: '2026-03-07T15:00:00Z', action: 'RESOLVED' }
        ]
      },
      {
        id: 2,
        agent_name: 'srv-02',
        cve_id: 'CVE-2023-5678',
        first_seen: '2026-03-06T08:00:00Z',
        last_seen: '2026-03-08T08:00:00Z',
        history: [
          { timestamp: '2026-03-06T10:00:00Z', action: 'DETECTED' }
        ]
      }
    ]

    defaultProps = {
      selectedConnection: ref('1'),
      selectedAgents: ref([]),
      selectedVulns: ref([]),
      period: ref('7d'),
      customDate: ref('2026-03-08'),
      activeZoom: ref({ slotHours: 24, label: '1d' }),
      getConnectionName: () => 'Demo Connection'
    }

    timeline = useTimelineData(defaultProps)
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  describe('build function', () => {
    it('builds timeline successfully with default data', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })

      const result = await timeline.build()

      expect(result.initialZoom).toBe(2) // 7d period
      expect(timeline.hasBuilt.value).toBe(true)
      expect(timeline.allSlots.value.length).toBeGreaterThan(0)
      expect(timeline.latestSnap.value.total).toBe(2)
    })

    it('handles empty connection gracefully', async () => {
      const emptyTimeline = useTimelineData({
        ...defaultProps,
        selectedConnection: ref('')
      })

      const result = await emptyTimeline.build()
      expect(result.initialZoom).toBe(0)
      expect(emptyTimeline.hasBuilt.value).toBe(false)
    })

    it('handles API errors gracefully', async () => {
      vulnService.getVulns.mockRejectedValueOnce(new Error('API Error'))

      await expect(timeline.build()).rejects.toThrow('API Error')
      expect(timeline.errorMessage.value).toContain('generar la línea de tiempo')
    })

    it('filters by selected agents', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })

      const filteredTimeline = useTimelineData({
        ...defaultProps,
        selectedAgents: ref(['srv-01'])
      })

      await filteredTimeline.build()

      expect(filteredTimeline.latestSnap.value.total).toBe(1)
      expect(filteredTimeline.latestSnap.value.details[0].agent_name).toBe('srv-01')
    })

    it('filters by selected vulnerabilities', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })

      const filteredTimeline = useTimelineData({
        ...defaultProps,
        selectedVulns: ref(['CVE-2023-1234'])
      })

      await filteredTimeline.build()

      expect(filteredTimeline.latestSnap.value.total).toStrictEqual(1)
      expect(filteredTimeline.latestSnap.value.details[0].cve_id).toBe('CVE-2023-1234')
    })
  })

  describe('period handling', () => {
    beforeEach(() => {
      vulnService.getVulns.mockResolvedValue({ data: mockVulnData })
    })

    it('handles 24h period correctly', async () => {
      const timeline24h = useTimelineData({
        ...defaultProps,
        period: ref('24h')
      })

      const result = await timeline24h.build()
      expect(result.initialZoom).toBe(4)
    })

    it('handles day period correctly', async () => {
      const timelineDay = useTimelineData({
        ...defaultProps,
        period: ref('day')
      })

      const result = await timelineDay.build()
      expect(result.initialZoom).toBe(5)
    })

    it('handles 30d period correctly', async () => {
      const timeline30d = useTimelineData({
        ...defaultProps,
        period: ref('30d')
      })

      const result = await timeline30d.build()
      expect(result.initialZoom).toBe(0)
    })

    it('handles all period correctly', async () => {
      const timelineAll = useTimelineData({
        ...defaultProps,
        period: ref('all')
      })

      const result = await timelineAll.build()
      expect(result.initialZoom).toBe(0)
    })
  })

  describe('snapshotAt function', () => {
    it('caches snapshots correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const timestamp = Date.now()
      const snapshot1 = timeline.snapshotAt(timestamp)
      const snapshot2 = timeline.snapshotAt(timestamp)

      expect(snapshot1).toStrictEqual(snapshot2)
      expect(snapshot1.total).toBe(2)
    })

    it('calculates vulnerability states correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const testTime = new Date('2026-03-07T16:00:00Z').getTime()
      const snapshot = timeline.snapshotAt(testTime)

      expect(snapshot.total).toBe(2)
      expect(snapshot.pending).toBe(1)
      expect(snapshot.resolved).toBe(1)
    })
  })

  describe('getVulnerabilityStateAtTime function', () => {
    it('returns null for vulnerabilities not yet seen', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const earlyTime = new Date('2026-03-06T00:00:00Z').getTime()

      const snapshot = timeline.snapshotAt(earlyTime)
      expect(snapshot.details.length).toBe(0)
    })

    it('determines ACTIVE state correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const testTime = new Date('2026-03-06T12:00:00Z').getTime()
      const snapshot = timeline.snapshotAt(testTime)

      expect(snapshot.details.length).toBe(1)
      expect(snapshot.details[0].status).toBe('ACTIVE')
    })

    it('determines RESOLVED state correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const testTime = new Date('2026-03-07T16:00:00Z').getTime()
      const snapshot = timeline.snapshotAt(testTime)

      const srv01Detail = snapshot.details.find(d => d.agent_name === 'srv-01')
      expect(srv01Detail.status).toBe('RESOLVED')
      expect(srv01Detail.resolved_at).toBe('2026-03-07T15:00:00Z')
    })
  })

  describe('getTimelineEventInSlot function', () => {
    it('finds first_seen events correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const vuln = mockVulnData[0]
      const eventTime = new Date(vuln.first_seen).getTime()

      // Buscar el slot pintado que contenga la fecha del evento
      const paintedSlots = timeline.allSlots.value.filter(slot => slot.painted)
      const relevantSlot = paintedSlots.find(slot =>
        slot.startMs <= eventTime && slot.endMs >= eventTime
      )

      expect(relevantSlot).toBeDefined()
      const vulnDetail = relevantSlot.details.find(d => d.id === vuln.id)

      expect(vulnDetail.timeline_event_at).toBe(vuln.first_seen)
      expect(vulnDetail.timeline_event_label).toBe('DETECTED_APP')
    })

    it('finds history events correctly', async () => {
      const historyTestData = [
        {
          id: 1,
          agent_name: 'srv-01',
          cve_id: 'CVE-2023-1234',
          first_seen: '2026-03-07T10:00:00Z',
          last_seen: '2026-03-08T10:00:00Z',
          history: [
            { timestamp: '2026-03-07T12:00:00Z', action: 'DETECTED' },
            { timestamp: '2026-03-08T15:00:00Z', action: 'RESOLVED' }
          ]
        }
      ]

      vulnService.getVulns.mockResolvedValueOnce({ data: historyTestData })

      const historyTimeline = useTimelineData({
        ...defaultProps,
        period: ref('7d')
      })

      await historyTimeline.build()

      const march8Slots = historyTimeline.allSlots.value.filter(slot => {
        const slotDate = new Date(slot.startMs)
        return slotDate.getUTCDate() === 8 && slot.painted
      })

      expect(march8Slots.length).toBeGreaterThan(0)
      const vulnDetail = march8Slots[0].details.find(d => d.id === 1)

      expect(vulnDetail.timeline_event_at).toBe('2026-03-08T15:00:00Z')
      expect(vulnDetail.timeline_event_label).toBe('RESOLVED')
    })
  })

  describe('slot generation and types', () => {
    it('generates correct slot types', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const slots = timeline.allSlots.value
      expect(slots.length).toBeGreaterThan(0)

      const slot = slots[0]
      expect(slot).toHaveProperty('startMs')
      expect(slot).toHaveProperty('endMs')
      expect(slot).toHaveProperty('painted')
      expect(slot).toHaveProperty('type')
      expect(slot).toHaveProperty('total')
      expect(slot).toHaveProperty('pending')
      expect(slot).toHaveProperty('resolved')
      expect(['none', 'detection', 'resolution', 'mixed']).toContain(slot.type)
    })

    it('calculates painted slots correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const paintedCount = timeline.paintedCount.value
      expect(paintedCount).toBeGreaterThan(0)
    })
  })

  describe('summarizeChanges function', () => {
    it('detects detection events', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const slots = timeline.allSlots.value
      const hasDetectionSlots = slots.some(slot => slot.type === 'detection' || slot.type === 'mixed')
      expect(hasDetectionSlots).toBe(true)
    })

    it('detects resolution events', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      const slots = timeline.allSlots.value
      const hasResolutionSlots = slots.some(slot => slot.type === 'resolution' || slot.type === 'mixed')
      expect(hasResolutionSlots).toBe(true)
    })
  })

  describe('edge cases', () => {
    it('handles vulnerabilities with no history', async () => {
      const noHistoryData = [{
        id: 1,
        agent_name: 'srv-01',
        cve_id: 'CVE-2023-1234',
        first_seen: '2026-03-07T10:00:00Z',
        history: []
      }]

      vulnService.getVulns.mockResolvedValueOnce({ data: noHistoryData })

      const result = await timeline.build()
      expect(result.initialZoom).toBe(2)
      expect(timeline.latestSnap.value.total).toBe(1)
    })

    it('handles invalid dates gracefully', async () => {
      const invalidDateData = [{
        id: 1,
        agent_name: 'srv-01',
        cve_id: 'CVE-2023-1234',
        first_seen: 'invalid-date',
        history: []
      }]

      vulnService.getVulns.mockResolvedValueOnce({ data: invalidDateData })

      const result = await timeline.build()
      expect(result.initialZoom).toBe(2)
    })

    it('handles empty history arrays', async () => {
      const emptyHistoryData = [{
        id: 1,
        agent_name: 'srv-01',
        cve_id: 'CVE-2023-1234',
        first_seen: '2026-03-07T10:00:00Z',
        history: null
      }]

      vulnService.getVulns.mockResolvedValueOnce({ data: emptyHistoryData })

      const result = await timeline.build()
      expect(result.initialZoom).toBe(2)
    })

    it('ignores corrupt dates when building the all-time range', async () => {
      vulnService.getVulns.mockResolvedValueOnce({
        data: [{
          id: 44,
          first_seen: '1175-01-01T00:00:00Z',
          last_seen: '1175-01-02T00:00:00Z',
          status: 'RESOLVED',
          history: [{ timestamp: '1175-01-01T00:00:00Z', action: 'DETECTED' }]
        }]
      })
      const allTimeTimeline = useTimelineData({ ...defaultProps, period: ref('all') })

      await allTimeTimeline.build()

      expect(allTimeTimeline.allSlots.value).toEqual([])
      expect(allTimeTimeline.latestSnap.value.total).toBe(0)
    })
  })

  describe('fetchConnectionVulns function', () => {
    it('loads ten API pages at a time and fetches the next batch only on demand', async () => {
      vi.useRealTimers()
      const pageRows = Array.from({ length: 500 }, (_, index) => ({
        id: index + 1,
        agent_name: 'srv-01',
        cve_id: `CVE-2026-${index}`,
        first_seen: '2026-03-07T10:00:00Z',
        history: []
      }))
      timelineService.getPage.mockResolvedValue({ data: { items: pageRows, total: 10500 } })
      const batchedTimeline = useTimelineData(defaultProps)

      await batchedTimeline.build()
      expect(timelineService.getPage).toHaveBeenCalledTimes(10)
      expect(batchedTimeline.loadedCount.value).toBe(5000)
      expect(batchedTimeline.hasMore.value).toBe(true)

      await batchedTimeline.loadMore()
      expect(timelineService.getPage).toHaveBeenCalledTimes(20)
      expect(batchedTimeline.loadedCount.value).toBe(10000)
      expect(batchedTimeline.hasMore.value).toBe(true)
    }, 15000)

    it('deduplicates overlapping history downloads for the same connection', async () => {
      vulnService.getVulns.mockResolvedValueOnce({
        data: mockVulnData,
        headers: { 'x-total-count': String(mockVulnData.length) }
      })

      const [first, second] = await Promise.all([
        timeline.fetchConnectionVulns(),
        timeline.fetchConnectionVulns()
      ])

      expect(vulnService.getVulns).toHaveBeenCalledOnce()
      expect(first).toEqual(second)
    })

    it('sets warning when limit is reached', async () => {
      const largeData = Array.from({ length: 500 }, (_, i) => ({
        id: i,
        first_seen: '2026-03-07T10:00:00Z',
        history: []
      }))

      vulnService.getVulns.mockResolvedValueOnce({ data: largeData })

      await timeline.fetchConnectionVulns()

      expect(timeline.warningMessage.value).toContain('500')
      expect(timeline.warningMessage.value).toContain('truncado')
    })

    it('handles API response without data array', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: null })

      const result = await timeline.fetchConnectionVulns()
      expect(result).toEqual([])
    })
  })

  describe('zoom levels and slot calculations', () => {
    it('handles different zoom levels correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })

      const zoomTimeline = useTimelineData({
        ...defaultProps,
        activeZoom: ref({ slotHours: 1, label: '1h' })
      })

      await zoomTimeline.build()

      const slots = zoomTimeline.allSlots.value
      expect(slots.length).toBeGreaterThan(0)

      slots.forEach(slot => {
        expect(slot.painted).toBe(true)
        expect(slot.details.length).toBeGreaterThan(0)
      })

      slots.forEach(slot => {
        slot.details.forEach(vuln => {
          expect(vuln.timeline_event_at).not.toBeNull()
          expect(vuln.timeline_event_label).not.toBeNull()
        })
      })
    })

    it('handles day granularity correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })

      const dayZoomTimeline = useTimelineData({
        ...defaultProps,
        activeZoom: ref({ slotHours: 48, label: '2d' })
      })

      await dayZoomTimeline.build()

      const slots = dayZoomTimeline.allSlots.value
      expect(slots.length).toBeGreaterThan(0)
    })
  })

  describe('computed properties', () => {
    it('allSlots returns empty array when not built', () => {
      const unbuiltTimeline = useTimelineData(defaultProps)
      expect(unbuiltTimeline.allSlots.value).toEqual([])
    })

    it('paintedCount works correctly', async () => {
      vulnService.getVulns.mockResolvedValueOnce({ data: mockVulnData })
      await timeline.build()

      expect(typeof timeline.paintedCount.value).toBe('number')
      expect(timeline.paintedCount.value).toBeGreaterThanOrEqual(0)
    })
  })
})
