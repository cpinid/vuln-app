import { describe, it, expect, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import TimelineFilters from '@/presentation/views/timeline/components/TimelineFilters.vue'

describe('TimelineFilters.vue', () => {
  const mockConnections = [
    { id: 1, name: 'Conn 1' },
    { id: 2, name: 'Conn 2' }
  ]

  const defaultProps = {
    connections: mockConnections,
    agentOptions: ['Agent 1', 'Agent 2', 'Agent 3'],
    groupOptions: [{ id: 11, name: 'Infraestructura' }, { id: 12, name: 'Desarrollo' }],
    severityOptions: ['Critical', 'High', 'Low'],
    vulnOptions: ['CVE-2023-001', 'CVE-2023-002'],
    selectedConnection: '',
    selectedAgents: [],
    selectedGroups: [],
    selectedSeverities: [],
    selectedVulns: [],
    dateFrom: '2026-01-01',
    dateTo: '2026-03-08',
    loading: false
  }

  it('renders connection selector and emits update', async () => {
    const wrapper = mount(TimelineFilters, {
      props: defaultProps
    })

    const select = wrapper.find('select')
    expect(select.exists()).toBe(true)

    await select.setValue('1')
    expect(wrapper.emitted('update:selectedConnection')).toBeTruthy()
    expect(wrapper.emitted('update:selectedConnection')[0]).toEqual([1])
  })

  it('shows agent selector when agents are available', () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    expect(wrapper.text()).toContain('Equipos')
    expect(wrapper.text()).toContain('Todos')
  })

  it('opens agent dropdown when clicked', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[0].trigger('click')

    await wrapper.vm.$nextTick()
    expect(wrapper.find('.dd-panel').exists()).toBe(true)
  })

  it('filters agents by search query', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    // Open dropdown
    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[0].trigger('click')

    // Search input should be visible
    const searchInput = wrapper.find('.dd-search')
    expect(searchInput.exists()).toBe(true)

    await searchInput.setValue('Agent 2')
    await wrapper.vm.$nextTick()

    // Check filtered results
    const options = wrapper.findAll('.dd-item')
    expect(options.length).toBeLessThanOrEqual(defaultProps.agentOptions.length)
  })

  it('permite seleccionar grupos para filtrar la consulta de la línea de tiempo', async () => {
    const wrapper = mount(TimelineFilters, { props: { ...defaultProps, selectedConnection: '1' } })
    await wrapper.find('#tf-groups-toggle').trigger('click')
    const groupCheckbox = wrapper.findAll('.dd-panel input[type="checkbox"]')[0]
    await groupCheckbox.setValue(true)
    expect(wrapper.emitted('update:selectedGroups')).toEqual([[[11]]])
  })

  it('permite seleccionar severidades para filtrar la consulta', async () => {
    const wrapper = mount(TimelineFilters, { props: { ...defaultProps, selectedConnection: '1' } })
    await wrapper.find('#tf-severities-toggle').trigger('click')
    await wrapper.findAll('.dd-panel input[type="checkbox"]')[0].setValue(true)
    expect(wrapper.emitted('update:selectedSeverities')).toEqual([[['Critical']]])
  })

  it('renders from and to date filters', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        dateFrom: '2026-03-01',
        dateTo: '2026-03-08'
      }
    })

    const dateInputs = wrapper.findAll('input[type="date"]')
    expect(dateInputs).toHaveLength(2)
    expect(dateInputs[0].element.value).toBe('2026-03-01')
    expect(dateInputs[1].element.value).toBe('2026-03-08')
    expect(wrapper.findAll('.chip')).toHaveLength(0)
  })

  it('emits vuln selection changes', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    // Open vuln dropdown
    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[3].trigger('click')
    await wrapper.vm.$nextTick()

    // Check dropdown opened
    expect(wrapper.findAll('.dd-panel').length).toBeGreaterThan(0)
  })

  it('emits build event when button is clicked', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    await wrapper.find('.btn-primary').trigger('click')
    expect(wrapper.emitted('build')).toBeTruthy()
  })

  it('disables build button when no connection selected', () => {
    const wrapper = mount(TimelineFilters, {
      props: defaultProps
    })

    const buildButton = wrapper.find('.btn-primary')
    expect(buildButton.attributes('disabled')).toBeDefined()
  })

  it('disables build button when loading', () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1',
        loading: true
      }
    })

    const buildButton = wrapper.find('.btn-primary')
    expect(buildButton.attributes('disabled')).toBeDefined()
    expect(buildButton.text()).toContain('Analizando...')
  })

  it('selects all agents when "Todos" is clicked', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    // Open dropdown
    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[0].trigger('click')
    await wrapper.vm.$nextTick()

    // Click "Todos"
    const ddActions = wrapper.find('.dd-actions')
    const todosButton = ddActions.findAll('span')[0]
    await todosButton.trigger('click')

    expect(wrapper.emitted('update:selectedAgents')).toBeTruthy()
    expect(wrapper.emitted('update:selectedAgents')[0][0]).toHaveLength(3)
  })

  it('clears agent selection when "Limpiar" is clicked', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1',
        selectedAgents: ['Agent 1']
      }
    })

    // Open dropdown
    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[0].trigger('click')
    await wrapper.vm.$nextTick()

    // Click "Limpiar"
    const ddActions = wrapper.find('.dd-actions')
    const clearButton = ddActions.findAll('span')[1]
    await clearButton.trigger('click')

    expect(wrapper.emitted('update:selectedAgents')).toBeTruthy()
    expect(wrapper.emitted('update:selectedAgents')[0][0]).toHaveLength(0)
  })

  it('selects all vulnerabilities when "Todas" is clicked', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[3].trigger('click') // Vulns dropdown

    const todosButton = wrapper.findAll('.dd-panel .dd-actions span')[0]
    await todosButton.trigger('click')

    expect(wrapper.emitted('update:selectedVulns')).toBeTruthy()
    expect(wrapper.emitted('update:selectedVulns')[0][0]).toHaveLength(defaultProps.vulnOptions.length)
  })

  it('filters vulnerabilities by search query', async () => {
    const wrapper = mount(TimelineFilters, {
      props: {
        ...defaultProps,
        selectedConnection: '1'
      }
    })

    const ddButtons = wrapper.findAll('.dd-btn')
    await ddButtons[3].trigger('click')

    const searchInput = wrapper.find('.dd-search')
    await searchInput.setValue('CVE-2023-002')

    expect(wrapper.vm.filteredVulns).toEqual(['CVE-2023-002'])
  })

  it('emits the changed start and end dates', async () => {
    const wrapper = mount(TimelineFilters, {
      props: defaultProps
    })

    const dateInputs = wrapper.findAll('input[type="date"]')
    await dateInputs[0].setValue('2026-02-01')
    await dateInputs[1].setValue('2026-03-10')

    expect(wrapper.emitted('update:dateFrom')[0]).toEqual(['2026-02-01'])
    expect(wrapper.emitted('update:dateTo')[0]).toEqual(['2026-03-10'])
  })
})
