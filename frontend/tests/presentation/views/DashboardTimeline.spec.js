import { beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, nextTick } from 'vue'
import { flushPromises, mount } from '@vue/test-utils'
import DashboardTimeline from '@/presentation/views/components/DashboardTimeline.vue'

const timelineMocks = vi.hoisted(() => ({
  vulns: [],
  connectionVulns: [],
  build: vi.fn(),
  fetchConnectionVulns: vi.fn(),
  invalidateCache: vi.fn(),
  loadMore: vi.fn(),
  setZoomLevel: vi.fn(),
  normalizeViewIndex: vi.fn(),
  moveLeft: vi.fn(),
  moveRight: vi.fn(),
  zoomIn: vi.fn(),
  zoomOut: vi.fn()
}))

vi.mock('@/presentation/views/timeline/useTimelineData', async () => {
  const { ref } = await import('vue')
  return {
    default: () => ({
      loading: ref(false),
      hasBuilt: ref(true),
      allSlots: ref([{ cardLabel: 'Cambios', details: [] }]),
      paintedCount: ref(1),
      latestSnap: ref({ total: 1, pending: 1, resolved: 0 }),
      errorMessage: ref(''),
      warningMessage: ref(''),
      filteredVulnsData: ref(timelineMocks.vulns),
      build: timelineMocks.build,
      fetchConnectionVulns: timelineMocks.fetchConnectionVulns,
      invalidateCache: timelineMocks.invalidateCache,
      loadMore: timelineMocks.loadMore,
      hasMore: ref(false),
      loadedCount: ref(timelineMocks.vulns.length),
      totalCount: ref(timelineMocks.vulns.length)
    })
  }
})

vi.mock('@/presentation/views/timeline/useTimelineNavigation', async () => {
  const { ref } = await import('vue')
  return {
    default: () => ({
      activeZoom: ref({ slotHours: 24, label: '1d' }),
      visibleCount: ref(1),
      viewStartIndex: ref(0),
      canMoveLeft: ref(false),
      canMoveRight: ref(true),
      canZoomIn: ref(true),
      canZoomOut: ref(false),
      moveLeft: timelineMocks.moveLeft,
      moveRight: timelineMocks.moveRight,
      zoomIn: timelineMocks.zoomIn,
      zoomOut: timelineMocks.zoomOut,
      setZoomLevel: timelineMocks.setZoomLevel,
      normalizeViewIndex: timelineMocks.normalizeViewIndex
    })
  }
})

vi.mock('@/application/services/timelineService', () => ({
  default: {
    getOptions: vi.fn().mockResolvedValue({ data: { agents: [], vulnerabilities: [] } }),
    refreshCache: vi.fn().mockResolvedValue({ data: { status: 'ready' } }),
    getCacheStatus: vi.fn().mockResolvedValue({ data: { running: false, ready: true } })
  }
}))

const FiltersStub = defineComponent({
  name: 'TimelineFilters',
  emits: ['update:selected-connection', 'connection-change', 'set-period', 'build'],
  setup(_, { emit }) {
    return {
      selectConnection: () => {
        emit('update:selected-connection', 'connection-1')
        emit('connection-change')
      },
      selectPeriod: () => emit('set-period', 'all'),
      buildTimeline: () => emit('build')
    }
  },
  template: `<div>
    <button data-test="select-connection" @click="selectConnection">Conectar</button>
    <button data-test="select-period" @click="selectPeriod">Todo</button>
    <button data-test="build" @click="buildTimeline">Generar</button>
  </div>`
})

const GanttStub = defineComponent({
  name: 'TimelineGanttView',
  props: ['items', 'allSlots', 'visibleSlots', 'yearLabel'],
  emits: ['open-slot', 'select-cell', 'move-left', 'move-right', 'zoom-in', 'zoom-out'],
  template: '<div data-test="gantt">{{ items.length }}</div>'
})

const ModalStub = defineComponent({
  name: 'TimelineDetailModal',
  props: ['show', 'eventData'],
  template: '<div data-test="modal" :data-open="show">{{ eventData?.cardLabel }}</div>'
})

const createVulnerability = (overrides = {}) => {
  const year = new Date().getFullYear()
  const date = (month, day) => new Date(year, month, day, 12).toISOString()

  return {
    id: 1,
    connection_id: 'connection-1',
    agent_id: 'agent-1',
    agent_name: 'Agent 1',
    cve_id: 'CVE-2026-0001',
    severity: 'HIGH',
    os_full: 'Ubuntu 24.04',
    status: 'ACTIVE',
    first_seen: date(0, 10),
    last_seen: date(9, 10),
    connection_sync_at: date(10, 20),
    historySorted: [
      { timestamp: date(1, 5), action: 'RESOLVED' },
      { timestamp: date(3, 5), action: 'REOPENED' }
    ],
    ...overrides
  }
}

const mountTimeline = () => mount(DashboardTimeline, {
  props: { connections: [{ id: 'connection-1', name: 'Cluster principal' }] },
  global: { stubs: { TimelineFilters: FiltersStub, TimelineGanttView: GanttStub, TimelineDetailModal: ModalStub } }
})

describe('DashboardTimeline.vue', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.removeItem('role')
    timelineMocks.vulns = [
      createVulnerability(),
      createVulnerability({
        id: 2,
        cve_id: 'CVE-2026-0002',
        status: 'RESOLVED',
        historySorted: [],
        last_seen: new Date(new Date().getFullYear(), 3, 10, 12).toISOString()
      }),
      createVulnerability({
        id: 3,
        cve_id: 'CVE-2025-0003',
        first_seen: new Date(new Date().getFullYear() - 1, 0, 10).toISOString(),
        last_seen: new Date(new Date().getFullYear() - 1, 2, 10).toISOString(),
        historySorted: [{ timestamp: new Date(new Date().getFullYear() - 1, 2, 1).toISOString(), action: 'RESOLVED' }],
        status: 'RESOLVED'
      })
    ]
    timelineMocks.connectionVulns = timelineMocks.vulns
    timelineMocks.fetchConnectionVulns.mockResolvedValue(timelineMocks.connectionVulns)
    timelineMocks.build.mockResolvedValue({ initialZoom: { slotHours: 12, label: '12h' } })
  })

  it('construye filas con colores por estado y fechas exactas de transición', async () => {
    const wrapper = mountTimeline()
    const gantt = wrapper.findComponent(GanttStub)

    expect(gantt.exists()).toBe(true)
    expect(gantt.props('items').map(item => item.cve)).toEqual(['CVE-2025-0003', 'CVE-2026-0001', 'CVE-2026-0002'])
    expect(gantt.props('items')[1].stateSpans.map(span => span.state)).toEqual(['detected', 'resolved', 'reopened'])
    expect(gantt.props('items')[1].eventMarkers.map(event => event.action)).toEqual(['DETECTED', 'RESOLVED', 'REOPENED'])
    expect(gantt.props('items')[1].eventMarkers[1].dateLabel).toContain('05-02')
    const finalSpan = gantt.props('items')[1].stateSpans.at(-1)
    const yearStart = new Date(new Date().getFullYear(), 0, 1).getTime()
    const syncAt = new Date(createVulnerability().connection_sync_at).getTime()
    expect(finalSpan.left + finalSpan.width).toBeCloseTo((syncAt - yearStart) / (Date.now() - yearStart) * 100, 2)
    expect(gantt.props('items')[2].eventMarkers.at(-1).estimated).toBe(true)

    gantt.vm.$emit('open-slot', { cardLabel: 'Actividad de hoy', details: [{ cve_id: 'CVE-1' }] })
    await nextTick()
    expect(wrapper.findComponent(ModalStub).props('show')).toBe(true)
    expect(wrapper.findComponent(ModalStub).props('eventData').cardLabel).toBe('Actividad de hoy')

    gantt.vm.$emit('select-cell', { item: { cve: 'CVE-2026-0001' }, event: { label: 'RESUELTO', dateLabel: '05-02-2026', details: [] } })
    await nextTick()
    expect(wrapper.findComponent(ModalStub).props('eventData').cardLabel).toContain('05-02-2026')

    gantt.vm.$emit('select-cell', {
      item: { cve: 'CVE-2026-0001' },
      span: { state: 'resolved', startMs: new Date(new Date().getFullYear(), 1, 5, 12).getTime(), endMs: new Date(new Date().getFullYear(), 2, 5, 12).getTime(), details: [] }
    })
    await nextTick()
    expect(wrapper.findComponent(ModalStub).props('eventData').cardLabel).toContain('RESUELTO')
  })

  it('renderiza las filas del Gantt por bloques de 500 registros', async () => {
    timelineMocks.vulns = Array.from({ length: 505 }, (_, index) => createVulnerability({
      id: index + 1,
      cve_id: `CVE-2026-${String(index + 1).padStart(4, '0')}`
    }))
    const wrapper = mountTimeline()
    const gantt = wrapper.findComponent(GanttStub)

    expect(gantt.props('items')).toHaveLength(500)
    expect(wrapper.text()).toContain('Mostrando 1–500 de 505 registros')

    const nextButton = wrapper.findAll('button').find(button => button.text() === 'Siguiente')
    await nextButton.trigger('click')
    await nextTick()

    expect(gantt.props('items')).toHaveLength(5)
    expect(wrapper.text()).toContain('Mostrando 501–505 de 505 registros')
  })

  it('carga las opciones de filtros y construye la vista sin controles de zoom', async () => {
    const wrapper = mountTimeline()
    await wrapper.find('[data-test="select-connection"]').trigger('click')
    await flushPromises()

    expect(timelineMocks.fetchConnectionVulns).not.toHaveBeenCalled()
    expect(timelineMocks.invalidateCache).toHaveBeenCalledOnce()

    await wrapper.find('[data-test="build"]').trigger('click')
    await flushPromises()
    expect(timelineMocks.build).toHaveBeenCalledOnce()
    expect(wrapper.findComponent(GanttStub).props('yearLabel')).toBe(String(new Date().getFullYear()))
  })

  it('no descarga el historial al seleccionar conexión; espera a generar vista', async () => {
    timelineMocks.fetchConnectionVulns.mockRejectedValueOnce(new Error('offline'))
    const wrapper = mountTimeline()

    await wrapper.vm.refresh()
    expect(timelineMocks.fetchConnectionVulns).not.toHaveBeenCalled()

    await wrapper.find('[data-test="select-connection"]').trigger('click')
    await flushPromises()
    expect(timelineMocks.fetchConnectionVulns).not.toHaveBeenCalled()

    await wrapper.find('[data-test="build"]').trigger('click')
    await flushPromises()
    expect(timelineMocks.build).toHaveBeenCalledOnce()
  })
})
