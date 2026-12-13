import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import Timeline from '@/presentation/views/Timeline.vue'
import wazuhService from '@/application/services/wazuhService'

vi.mock('@/application/services/wazuhService', () => ({
  default: { getConnections: vi.fn() }
}))

const DashboardTimelineStub = {
  name: 'DashboardTimeline',
  props: ['connections'],
  template: '<div data-test="dashboard-timeline">Timeline</div>'
}

describe('Timeline.vue', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    wazuhService.getConnections.mockResolvedValue({ data: [{ id: 1, name: 'Wazuh 1' }] })
  })

  it('loads connections and delegates to the shared paginated timeline', async () => {
    const wrapper = mount(Timeline, { global: { stubs: { DashboardTimeline: DashboardTimelineStub } } })
    await flushPromises()

    expect(wazuhService.getConnections).toHaveBeenCalledOnce()
    expect(wrapper.find('[data-test="dashboard-timeline"]').exists()).toBe(true)
    expect(wrapper.findComponent(DashboardTimelineStub).props('connections')).toEqual([
      { id: 1, name: 'Wazuh 1' }
    ])
  })

  it('shows an error if connections cannot be loaded', async () => {
    wazuhService.getConnections.mockRejectedValueOnce(new Error('offline'))
    const wrapper = mount(Timeline, { global: { stubs: { DashboardTimeline: DashboardTimelineStub } } })
    await flushPromises()

    expect(wrapper.find('.status-error').text()).toContain('No se pudieron cargar las conexiones')
  })
})
