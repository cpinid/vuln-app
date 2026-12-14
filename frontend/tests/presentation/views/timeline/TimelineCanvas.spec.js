import { describe, it, expect } from 'vitest'
import { mount } from '@vue/test-utils'
import TimelineCanvas from '@/presentation/views/timeline/components/TimelineCanvas.vue'

const visibleSlots = [
  {
    startMs: 1,
    painted: true,
    type: 'detection',
    tickLabel: '08/03',
    cardLabel: '08/03 2026',
    total: 4,
    pending: 3,
    resolved: 1,
    details: [{ id: 1 }]
  },
  {
    startMs: 2,
    painted: false,
    type: 'none',
    tickLabel: '09/03',
    cardLabel: '09/03 2026',
    total: 0,
    pending: 0,
    resolved: 0,
    details: []
  }
]

describe('TimelineCanvas.vue', () => {
  it('no renderiza controles de navegación o zoom', () => {
    const wrapper = mount(TimelineCanvas, { props: { yearLabel: '2026' } })
    expect(wrapper.findAll('.btn-icon')).toHaveLength(0)
    expect(wrapper.text()).toContain('2026')
  })

  it('ubica los cambios de estado y muestra la fecha exacta al enfocar el marcador', async () => {
    const item = {
      cve: 'CVE-2026-0001', severity: 'HIGH', os: 'Linux', stateSpans: [
        { state: 'detected', left: 10, width: 30, startMs: 1, endMs: 2, details: [] },
        { state: 'resolved', left: 40, width: 20, startMs: 2, endMs: 3, details: [] }
      ], eventMarkers: [
        { action: 'DETECTED', left: 10, label: 'PENDIENTE', dateLabel: '01-01-2026, 12:00:00', details: [] },
        { action: 'REOPENED', left: 30, label: 'ACTIVO', dateLabel: '03-02-2026, 12:00:00', details: [] },
        { action: 'RESOLVED', left: 40, label: 'RESUELTO', dateLabel: '05-02-2026, 12:00:00', details: [] }
      ]
    }
    const wrapper = mount(TimelineCanvas, { props: { items: [item], yearLabel: '2026' } })
    expect(wrapper.find('.state-segment.detected').exists()).toBe(true)
    expect(wrapper.find('.state-segment.resolved').exists()).toBe(true)
    expect(wrapper.find('.event-tooltip').text()).toContain('01-01-2026, 12:00:00')
    expect(wrapper.find('.event-marker.detected').exists()).toBe(true)
    expect(wrapper.find('.event-marker.reopened').exists()).toBe(true)
    expect(wrapper.find('.event-marker.resolved').exists()).toBe(true)
    await wrapper.find('.event-marker.resolved').trigger('click')
    expect(wrapper.emitted('select-cell')[0][0].event.action).toBe('RESOLVED')
    await wrapper.find('.state-segment.detected').trigger('click')
    expect(wrapper.emitted('select-cell')[1][0].span.startMs).toBe(1)
  })

  it('computes stageStyle correctly', () => {
    const wrapper = mount(TimelineCanvas, {
      props: {
        allSlots: visibleSlots,
        visibleSlots,
        paintedCount: 1,
        activeZoom: { label: '30D' }
      }
    })

    const stage = wrapper.find('.ig-stage')
    expect(stage.attributes('style')).toContain('--slot-count: 2')
  })

  it('renders painted and empty slots correctly', () => {
    const wrapper = mount(TimelineCanvas, {
      props: {
        allSlots: visibleSlots,
        visibleSlots,
        paintedCount: 1,
        activeZoom: { label: '30D' }
      }
    })

    const segments = wrapper.findAll('.ig-segment')
    expect(segments[0].classes()).toContain('detection')
    expect(segments[1].classes()).toContain('empty')
  })
})
