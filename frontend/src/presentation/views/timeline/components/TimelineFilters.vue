<template>
  <div class="card filter-panel">
    <div class="filter-row">
      <!-- Conexión Wazuh -->
      <div class="f-group">
        <label for="tf-connection">Conexión Wazuh</label>
        <select id="tf-connection" v-model="connectionModel" @change="emit('connection-change')" class="filter-input">
          <option value="" disabled>Selecciona servidor...</option>
          <option v-for="conn in connections" :key="conn.id" :value="conn.id">{{ conn.name }}</option>
        </select>
      </div>

      <div class="f-group popover-wrap" ref="agentsWrapRef">
        <label for="tf-agents-toggle">Equipos / Agentes</label>
        <button id="tf-agents-toggle" type="button" class="filter-input dd-btn" @click.stop="toggleDropdown('agents')">
          <span>{{ selectedAgentsModel.length ? selectedAgentsModel.length + ' sel.' : 'Todos' }}</span>
          <span>▼</span>
        </button>
        <div v-if="dropdowns.agents" class="dd-panel fade-in" @click.stop>
          <input type="text" v-model="search.agent" placeholder="Buscar agente..." class="dd-search" aria-label="Buscar agente">
          <div class="dd-actions">
            <span @click="selectAllAgents">Todos</span>
            <span @click="clearAgents">Limpiar</span>
            <span class="btn-close-tag" @click="dropdowns.agents = false">Listo ✓</span>
          </div>
          <div class="dd-list custom-scroll">
            <label v-for="agent in filteredAgents" :key="agent" class="dd-item">
              <input type="checkbox" :value="agent" v-model="selectedAgentsModel"> {{ agent }}
            </label>
          </div>
        </div>
      </div>

      <div class="f-group popover-wrap" ref="groupsWrapRef">
        <label for="tf-groups-toggle">Grupos</label>
        <button id="tf-groups-toggle" type="button" class="filter-input dd-btn" @click.stop="toggleDropdown('groups')">
          <span>{{ selectedGroupsModel.length ? selectedGroupsModel.length + ' sel.' : 'Todos los grupos disponibles' }}</span>
          <span>▼</span>
        </button>
        <div v-if="dropdowns.groups" class="dd-panel fade-in" @click.stop>
          <input type="text" v-model="search.group" placeholder="Buscar grupo..." class="dd-search" aria-label="Buscar grupo">
          <div class="dd-actions">
            <span @click="selectAllGroups">Todos</span>
            <span @click="clearGroups">Limpiar</span>
            <span class="btn-close-tag" @click="dropdowns.groups = false">Listo ✓</span>
          </div>
          <div class="dd-list custom-scroll">
            <label v-for="group in filteredGroups" :key="group.id" class="dd-item">
              <input type="checkbox" :value="group.id" v-model="selectedGroupsModel"> {{ group.name }}
            </label>
            <span v-if="!filteredGroups.length" class="dd-item">No hay grupos disponibles</span>
          </div>
        </div>
      </div>

      <div class="f-group popover-wrap" ref="severitiesWrapRef">
        <label for="tf-severities-toggle">Severidad</label>
        <button id="tf-severities-toggle" type="button" class="filter-input dd-btn" @click.stop="toggleDropdown('severities')">
          <span>{{ selectedSeveritiesModel.length ? selectedSeveritiesModel.length + ' sel.' : 'Todas' }}</span>
          <span>▼</span>
        </button>
        <div v-if="dropdowns.severities" class="dd-panel fade-in" @click.stop>
          <input type="text" v-model="search.severity" placeholder="Buscar severidad..." class="dd-search" aria-label="Buscar severidad">
          <div class="dd-actions">
            <span @click="selectAllSeverities">Todas</span>
            <span @click="clearSeverities">Limpiar</span>
            <span class="btn-close-tag" @click="dropdowns.severities = false">Listo ✓</span>
          </div>
          <div class="dd-list custom-scroll">
            <label v-for="severity in filteredSeverities" :key="severity" class="dd-item">
              <input type="checkbox" :value="severity" v-model="selectedSeveritiesModel"> {{ severity }}
            </label>
            <span v-if="!filteredSeverities.length" class="dd-item">No hay severidades disponibles</span>
          </div>
        </div>
      </div>

      <!-- Vulnerabilidades -->
      <div class="f-group popover-wrap" ref="vulnsWrapRef">
        <label for="tf-vulns-toggle">Vulnerabilidad</label>
        <button id="tf-vulns-toggle" type="button" class="filter-input dd-btn" @click.stop="toggleDropdown('vulns')">
          <span>{{ selectedVulnsModel.length ? selectedVulnsModel.length + ' sel.' : 'Todas' }}</span>
          <span>▼</span>
        </button>
        <div v-if="dropdowns.vulns" class="dd-panel fade-in" @click.stop>
          <input type="text" v-model="search.vuln" placeholder="Buscar CVE..." class="dd-search" aria-label="Buscar CVE">
          <div class="dd-actions">
            <span @click="selectAllVulns">Todas</span>
            <span @click="clearVulns">Limpiar</span>
            <span class="btn-close-tag" @click="dropdowns.vulns = false">Listo ✓</span>
          </div>
          <div class="dd-list custom-scroll">
            <label v-for="vuln in filteredVulns" :key="vuln" class="dd-item">
              <input type="checkbox" :value="vuln" v-model="selectedVulnsModel"> {{ vuln }}
            </label>
          </div>
        </div>
      </div>

      <div class="f-group date-range-group">
        <span class="f-label">Rango de fechas</span>
        <div class="date-range-inputs">
          <label for="tf-date-from">Desde</label>
          <input id="tf-date-from" type="date" v-model="dateFromModel" class="filter-input">
          <label for="tf-date-to">Hasta</label>
          <input id="tf-date-to" type="date" :min="dateFrom" v-model="dateToModel" class="filter-input">
        </div>
      </div>

      <div class="f-group f-action">
        <button class="btn btn-primary" @click="emit('build')" :disabled="!selectedConnection || !dateFrom || !dateTo || dateFrom > dateTo || loading">
          {{ loading ? 'Analizando...' : 'Generar Vista' }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, reactive, ref, onMounted, onBeforeUnmount } from 'vue'

const props = defineProps({
  connections: { type: Array, required: true },
  agentOptions: { type: Array, required: true },
  groupOptions: { type: Array, default: () => [] },
  severityOptions: { type: Array, default: () => [] },
  vulnOptions: { type: Array, required: true },
  selectedConnection: { type: [String, Number], default: '' },
  selectedAgents: { type: Array, required: true },
  selectedGroups: { type: Array, default: () => [] },
  selectedSeverities: { type: Array, default: () => [] },
  selectedVulns: { type: Array, required: true },
  dateFrom: { type: String, required: true },
  dateTo: { type: String, required: true },
  loading: { type: Boolean, default: false }
})

const emit = defineEmits([
  'update:selectedConnection',
  'update:selectedAgents',
  'update:selectedGroups',
  'update:selectedSeverities',
  'update:selectedVulns',
  'update:dateFrom',
  'update:dateTo',
  'connection-change',
  'build'
])

const agentsWrapRef = ref(null)
const vulnsWrapRef = ref(null)
const groupsWrapRef = ref(null)
const severitiesWrapRef = ref(null)

const connectionModel = computed({
  get: () => props.selectedConnection,
  set: value => emit('update:selectedConnection', value)
})

const selectedAgentsModel = computed({
  get: () => props.selectedAgents,
  set: value => emit('update:selectedAgents', value)
})

const selectedVulnsModel = computed({
  get: () => props.selectedVulns,
  set: value => emit('update:selectedVulns', value)
})

const selectedGroupsModel = computed({
  get: () => props.selectedGroups,
  set: value => emit('update:selectedGroups', value)
})

const selectedSeveritiesModel = computed({
  get: () => props.selectedSeverities,
  set: value => emit('update:selectedSeverities', value)
})

const dateFromModel = computed({
  get: () => props.dateFrom,
  set: value => emit('update:dateFrom', value)
})

const dateToModel = computed({
  get: () => props.dateTo,
  set: value => emit('update:dateTo', value)
})

const search = reactive({ agent: '', vuln: '', group: '', severity: '' })
const dropdowns = reactive({ agents: false, vulns: false, groups: false, severities: false })

const toggleDropdown = (key) => {
  for (const dropdown of Object.keys(dropdowns)) {
    dropdowns[dropdown] = dropdown === key ? !dropdowns[dropdown] : false
  }
}

// Acciones rápidas con auto-cierre
const selectAllAgents = () => {
  selectedAgentsModel.value = [...props.agentOptions]
  dropdowns.agents = false
}

const clearAgents = () => {
  selectedAgentsModel.value = []
  dropdowns.agents = false
}

const selectAllVulns = () => {
  selectedVulnsModel.value = [...props.vulnOptions]
  dropdowns.vulns = false
}

const clearVulns = () => {
  selectedVulnsModel.value = []
  dropdowns.vulns = false
}

const selectAllGroups = () => {
  selectedGroupsModel.value = props.groupOptions.map(group => group.id)
  dropdowns.groups = false
}

const clearGroups = () => {
  selectedGroupsModel.value = []
  dropdowns.groups = false
}

const selectAllSeverities = () => {
  selectedSeveritiesModel.value = [...props.severityOptions]
  dropdowns.severities = false
}

const clearSeverities = () => {
  selectedSeveritiesModel.value = []
  dropdowns.severities = false
}

const filteredAgents = computed(() =>
  props.agentOptions.filter(agent => agent.toLowerCase().includes(search.agent.toLowerCase()))
)

const filteredVulns = computed(() =>
  props.vulnOptions.filter(vuln => vuln.toLowerCase().includes(search.vuln.toLowerCase()))
)

const filteredGroups = computed(() =>
  props.groupOptions.filter(group => group.name.toLowerCase().includes(search.group.toLowerCase()))
)

const filteredSeverities = computed(() =>
  props.severityOptions.filter(severity => severity.toLowerCase().includes(search.severity.toLowerCase()))
)

// Detección nativa de clic exterior
const handleClickOutside = (event) => {
  if (agentsWrapRef.value && !agentsWrapRef.value.contains(event.target)) {
    dropdowns.agents = false
  }
  if (vulnsWrapRef.value && !vulnsWrapRef.value.contains(event.target)) {
    dropdowns.vulns = false
  }
  if (groupsWrapRef.value && !groupsWrapRef.value.contains(event.target)) {
    dropdowns.groups = false
  }
  if (severitiesWrapRef.value && !severitiesWrapRef.value.contains(event.target)) {
    dropdowns.severities = false
  }
}

onMounted(() => {
  document.addEventListener('click', handleClickOutside)
})

onBeforeUnmount(() => {
  document.removeEventListener('click', handleClickOutside)
})
</script>

<style scoped>
.filter-panel { 
  padding: 0; 
  margin-bottom: 1.5rem; 
  overflow: visible; 
}

.filter-row { 
  display: grid; 
  grid-template-columns: 1.2fr 1fr 1fr 1fr 1fr 1.6fr auto;
  align-items: stretch; 
}

.date-range-inputs {
  display: grid;
  grid-template-columns: auto minmax(115px, 1fr) auto minmax(115px, 1fr);
  align-items: center;
  gap: 0.45rem;
}

.date-range-inputs label { margin: 0; }
.date-range-inputs .filter-input { min-width: 0; padding-inline: 0.45rem; }

.f-group { 
  display: flex; 
  flex-direction: column; 
  padding: 1rem 1.2rem; 
  border-right: 1px solid var(--border); 
}

.f-group:last-child { 
  border-right: none; 
}

.f-group label, 
.f-group .f-label { 
  font-size: 0.7rem; 
  font-weight: 700; 
  color: var(--text-muted); 
  text-transform: uppercase; 
  margin-bottom: 0.5rem; 
}

.filter-input, .dd-btn { 
  width: 100%; 
  padding: 0.55rem 0.8rem; 
  border: 1px solid var(--border); 
  background: var(--bg-dark); 
  border-radius: var(--radius-sm); 
  color: var(--text-main); 
  cursor: pointer; 
}

.f-action { 
  justify-content: end; 
  background: var(--bg-hover); 
}

.popover-wrap { 
  position: relative; 
}

.dd-btn { 
  display: flex; 
  justify-content: space-between; 
  align-items: center; 
}

.dd-panel { 
  position: absolute; 
  top: calc(100% + 6px); 
  left: 0; 
  width: 280px; 
  border: 1px solid var(--border); 
  border-radius: var(--radius-md); 
  background: var(--bg-panel); 
  z-index: 50; 
  overflow: hidden; 
  box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
}

.dd-search { 
  width: 100%; 
  border: none; 
  border-bottom: 1px solid var(--border); 
  padding: 0.65rem 0.9rem; 
  background: var(--bg-hover); 
  color: var(--text-main); 
  outline: none;
}

.dd-actions { 
  display: flex; 
  justify-content: space-between; 
  align-items: center;
  padding: 0.5rem 0.9rem; 
  border-bottom: 1px solid var(--border); 
  font-size: 0.75rem; 
  color: var(--primary); 
}

.dd-actions span { 
  cursor: pointer; 
}

.btn-close-tag {
  font-weight: 700;
  color: var(--text-main);
  background: rgba(255, 255, 255, 0.08);
  padding: 2px 6px;
  border-radius: 4px;
}

.btn-close-tag:hover {
  background: var(--primary);
  color: #fff;
}

.dd-list { 
  max-height: 220px; 
  overflow-y: auto; 
}

.dd-item { 
  display: flex; 
  align-items: center;
  gap: 0.6rem; 
  padding: 0.45rem 0.9rem; 
  font-size: 0.82rem; 
  cursor: pointer;
  color: var(--text-main);
}

.dd-item:hover {
  background: var(--bg-hover);
}

.chip-row { 
  display: flex; 
  flex-wrap: wrap; 
  gap: 0.35rem; 
}

.chip { 
  padding: 0.4rem 0.8rem; 
  border: 1px solid var(--border); 
  border-radius: 6px; 
  background: var(--bg-dark); 
  font-size: 0.72rem; 
  font-weight: 700; 
  color: var(--text-muted); 
  cursor: pointer; 
}

.chip.on { 
  background: var(--primary); 
  border-color: var(--primary); 
  color: #fff; 
}

@media (max-width: 1100px) {
  .filter-row { grid-template-columns: 1fr 1fr; }
  .f-group { border-right: none; border-bottom: 1px solid var(--border); }
}

@media (max-width: 600px) {
  .filter-row { grid-template-columns: 1fr; }
  .date-range-inputs { grid-template-columns: auto minmax(0, 1fr); }
}
</style>
