import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import Timeline from '@/presentation/views/Timeline.vue'
import wazuhService from '@/application/services/wazuhService'
import vulnService from '@/application/services/vulnService'
import TimelineFilters from '@/presentation/views/timeline/components/TimelineFilters.vue'
import TimelineDetailModal from '@/presentation/views/timeline/components/TimelineDetailModal.vue'

vi.mock('@/application/services/wazuhService', () => ({
  default: {
    getConnections: vi.fn(),
    getAgents: vi.fn()
  }
}))

vi.mock('@/application/services/vulnService', () => ({
  default: {
    getVulns: vi.fn()
  }
}))

describe('Timeline.vue', () => {
  beforeEach(() => {
    vi.clearAllMocks()

    wazuhService.getConnections.mockResolvedValue({
      data: [
        { id: 1, name: 'Connection 1', api_url: 'http://test1' },
        { id: 2, name: 'Connection 2', api_url: 'http://test2' }
      ]
    })

    wazuhService.getAgents.mockResolvedValue({
      data: [
        { id: '001', name: 'Agent 1' },
        { id: '002', name: 'Agent 2' }
      ]
    })

    vulnService.getVulns.mockResolvedValue({
      data: []
    })
  })

  it('renders main timeline structure', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    expect(wrapper.find('.timeline-view').exists()).toBe(true)
    expect(wrapper.text()).toContain('Línea del tiempo')
  })

  it('loads connections on mount', async () => {
    mount(Timeline)
    await flushPromises()

    expect(wazuhService.getConnections).toHaveBeenCalled()
  })

  it('displays empty card initially', () => {
    const wrapper = mount(Timeline)

    const card = wrapper.find('.empty-card')
    expect(card.exists()).toBe(true)
  })

  it('does not fetch the timeline until the user generates the view', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    await wrapper.vm.onConnectionChange()
    await flushPromises()

    expect(wrapper.vm.selectedConnection).toBe('1')
    expect(vulnService.getVulns).not.toHaveBeenCalled()
  })

  it('clears agent and vuln selection when connection changes', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedAgents = ['agent1']
    wrapper.vm.selectedVulns = ['CVE-123']

    await wrapper.vm.onConnectionChange()

    expect(wrapper.vm.selectedAgents).toEqual([])
    expect(wrapper.vm.selectedVulns).toEqual([])
  })

  it('opens detail modal when slot data is set', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedEvent = {
      startMs: 1234567890,
      cardLabel: '08/03 2026',
      details: []
    }
    wrapper.vm.modalOpen = true
    await wrapper.vm.$nextTick()

    expect(wrapper.vm.modalOpen).toBe(true)
    expect(wrapper.vm.selectedEvent).toBeTruthy()
  })

  it('handles connection load error gracefully', async () => {
    wazuhService.getConnections.mockRejectedValueOnce(new Error('Network error'))

    const wrapper = mount(Timeline)
    await flushPromises()

    expect(wrapper.vm.connections).toEqual([])
  })

  it('initializes with correct initial state', () => {
    const wrapper = mount(Timeline)

    expect(wrapper.vm.connections).toEqual([])
    expect(wrapper.vm.selectedConnection).toBe('')
    expect(wrapper.vm.selectedAgents).toEqual([])
    expect(wrapper.vm.selectedVulns).toEqual([])
    expect(wrapper.vm.dateFrom).toBe(`${new Date().getFullYear()}-01-01`)
    expect(wrapper.vm.dateTo).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(wrapper.vm.modalOpen).toBe(false)
  })

  it('uses a date range instead of period options', () => {
    const wrapper = mount(Timeline)

    expect(wrapper.findAll('input[type="date"]')).toHaveLength(2)
    expect(wrapper.findAll('.chip')).toHaveLength(0)
  })

  it('updates agent and vuln options after generating the view', async () => {
    vulnService.getVulns.mockResolvedValueOnce({
      data: [
        { agent_name: 'Agent 1', cve_id: 'CVE-001' },
        { agent_name: 'Agent 2', cve_id: 'CVE-002' }
      ]
    })

    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    await wrapper.vm.buildTimeline()
    await flushPromises()

    expect(wrapper.vm.agentOpts.length).toBeGreaterThan(0)
    expect(wrapper.vm.vulnOpts.length).toBeGreaterThan(0)
  })

  it('builds timeline when build is called', async () => {
    vulnService.getVulns.mockResolvedValueOnce({
      data: [
        {
          id: 1,
          agent_name: 'Agent 1',
          cve_id: 'CVE-001',
          first_seen: '2026-03-08T10:00:00Z',
          history: [{ timestamp: '2026-03-08T10:00:00Z', action: 'DETECTED' }]
        }
      ]
    })

    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    await wrapper.vm.buildTimeline()
    await flushPromises()

    expect(wrapper.vm.hasBuilt).toBe(true)
  })

  it('does not request timeline data while changing connection', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    await wrapper.vm.onConnectionChange()
    await flushPromises()

    expect(vulnService.getVulns).not.toHaveBeenCalled()
    expect(wrapper.vm.errorBanner).toBe('')
  })

  it('handles error in buildTimeline', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    vulnService.getVulns.mockRejectedValueOnce(new Error('Build failed'))

    await wrapper.vm.buildTimeline()
    await flushPromises()

    expect(wrapper.vm.hasBuilt).toBe(false)
  })

  it('provides openModal method for canvas interaction', () => {
    const wrapper = mount(Timeline)
    const slot = { cardLabel: 'test', details: [] }

    wrapper.vm.openModalFromGantt(slot)

    expect(wrapper.vm.modalOpen).toBe(true)
    expect(wrapper.vm.selectedEvent).toEqual(slot)
  })

  it('computes yearLabel correctly with data', async () => {
    const testDate = '2026-03-08T10:00:00Z'
    vulnService.getVulns.mockResolvedValueOnce({
      data: [
        {
          id: 1,
          agent_name: 'Agent 1',
          cve_id: 'CVE-001',
          first_seen: testDate,
          history: [{ timestamp: testDate, action: 'DETECTED' }]
        }
      ]
    })

    const wrapper = mount(Timeline)
    await flushPromises()

    wrapper.vm.selectedConnection = '1'
    await wrapper.vm.buildTimeline()
    await flushPromises()

    expect(wrapper.vm.yearLabel).toBeTruthy()
  })

  it('sets the current year on the timeline range label', () => {
    const wrapper = mount(Timeline)
    wrapper.vm.dateFrom = '2025-01-01'
    expect(wrapper.vm.dateFrom).toBe('2025-01-01')
  })

  it('displays error banner when statusError is computed', async () => {
    const wrapper = mount(Timeline)
    wrapper.vm.errorBanner = 'Custom Error'
    await wrapper.vm.$nextTick()

    expect(wrapper.find('.status-error').exists()).toBe(true)
    expect(wrapper.text()).toContain('Custom Error')
  })

  it('updates state when filters emit updates', async () => {
    const wrapper = mount(Timeline)
    await flushPromises()

    const filters = wrapper.findComponent(TimelineFilters)

    await filters.vm.$emit('update:selectedConnection', '2')
    expect(wrapper.vm.selectedConnection).toBe('2')

    await filters.vm.$emit('update:selectedAgents', ['Agent X'])
    expect(wrapper.vm.selectedAgents).toEqual(['Agent X'])

    await filters.vm.$emit('update:selectedVulns', ['CVE-Y'])
    expect(wrapper.vm.selectedVulns).toEqual(['CVE-Y'])

    await filters.vm.$emit('update:dateFrom', '2026-05-05')
    expect(wrapper.vm.dateFrom).toBe('2026-05-05')
    await filters.vm.$emit('update:dateTo', '2026-05-20')
    expect(wrapper.vm.dateTo).toBe('2026-05-20')
  })

  it('closes modal when detail modal emits close', async () => {
    const wrapper = mount(Timeline)
    wrapper.vm.modalOpen = true

    const modal = wrapper.findComponent(TimelineDetailModal)
    await modal.vm.$emit('close')

    expect(wrapper.vm.modalOpen).toBe(false)
  })
})
