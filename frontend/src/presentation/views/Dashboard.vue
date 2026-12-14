<template>
  <div class="fade-in">
    <!-- Header Area -->
    <div class="header-actions">
      <div>
        <h1 class="title">Panorama de Amenazas</h1>
        <p class="subtitle">Visualiza y gestiona el inventario de vulnerabilidades reportado por Wazuh.</p>
      </div>
      <div v-if="isAdmin">
        <button class="btn btn-primary" @click="syncVulns" :disabled="syncing">
          <svg v-if="syncing" class="spin" xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
          <svg v-else xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.59-9.5l1.75 1.93"></path></svg>
          {{ syncing ? (syncProgress.total ? `Sincronizando ${syncProgress.processed}/${syncProgress.total}...` : 'Sincronizando con Wazuh...') : 'Forzar Sincronización' }}
        </button>
      </div>
    </div>

    <!-- Error states -->
    <div v-if="error" class="alert alert-danger fade-in">
      <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
      {{ error }}
    </div>

    <template v-if="activeView === 'list'">
    <!-- Filtros de Servidor del listado -->
    <div class="filter-toggle-bar">
      <button class="btn-filter-toggle" @click="showFilters = !showFilters">
        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
        </svg>
        <span>{{ showFilters ? 'Ocultar filtros' : 'Filtros de búsqueda' }}</span>
      </button>
      <button v-if="showFilters" class="btn-clear-filters" @click="clearFilters">
        <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M3 6h18"></path>
          <path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"></path>
          <path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"></path>
        </svg>
        <span>Limpiar</span>
      </button>
    </div>

    <div v-show="showFilters" class="card filter-panel" v-click-outside="closeAllDropdowns">
      <div class="filter-row" style="align-items: flex-end;">
        <div class="f-group">
          <label for="dash-filter-connection">Conexión Wazuh</label>
          <select id="dash-filter-connection" v-model="filters.connection_id" class="filter-input" @change="onDashboardConnectionChange">
            <option value="">Todas las conexiones</option>
            <option v-for="conn in connections" :key="conn.id" :value="conn.id">{{ conn.name }}</option>
          </select>
        </div>

        <div class="f-group">
          <label for="dash-filter-agent">Agente (Nombre)</label>
          <input id="dash-filter-agent" type="text" v-model="filters.agent_name" placeholder="Ej: ubuntu-server" class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label for="dash-filter-cve">CVE ID</label>
          <input id="dash-filter-cve" type="text" v-model="filters.cve_id" placeholder="Ej: CVE-2023-..." class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label for="dash-filter-package">Paquete</label>
          <input id="dash-filter-package" type="text" v-model="filters.package_name" placeholder="Ej: openssl" class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label for="dash-filter-severity">Severidad</label>
          <select id="dash-filter-severity" v-model="filters.severity" class="filter-input">
            <option value="">Todas</option>
            <option v-for="sev in severities.all" :key="sev.id" :value="sev.id">{{ sev.name}}</option>
          </select>
        </div>

        <div class="f-group">
          <label for="dash-filter-since">Detectada desde</label>
          <input id="dash-filter-since" type="datetime-local" v-model="filters.first_seen_since" class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group">
          <label for="dash-filter-until">Detectada hasta</label>
          <input id="dash-filter-until" type="datetime-local" v-model="filters.first_seen_until" class="filter-input" @keyup.enter="applyFilters">
        </div>

        <div class="f-group" style="flex: 0 0 auto;">
          <button class="btn btn-primary" @click="applyFilters" style="height: 38px;">Buscar</button>
        </div>
      </div>
    </div>
    </template>

    <div class="dashboard-tabs" role="tablist" aria-label="Vistas del dashboard">
      <button
        id="timeline-tab"
        class="dashboard-tab"
        :class="{ active: activeView === 'timeline' }"
        role="tab"
        :aria-selected="activeView === 'timeline'"
        aria-controls="timeline-panel"
        @click="activeView = 'timeline'"
      >Línea de Tiempo</button>
      <button
        id="vulnerabilities-tab"
        class="dashboard-tab"
        :class="{ active: activeView === 'list' }"
        role="tab"
        :aria-selected="activeView === 'list'"
        aria-controls="vulnerabilities-panel"
        @click="activeView = 'list'"
      >Listado de vulnerabilidades</button>
      <button
        id="agents-tab"
        class="dashboard-tab"
        :class="{ active: activeView === 'agents' }"
        role="tab"
        :aria-selected="activeView === 'agents'"
        aria-controls="agents-panel"
        @click="activeView = 'agents'"
      >Inventario de agentes</button>
    </div>

    <section v-if="activeView === 'timeline'" id="timeline-panel" role="tabpanel" aria-labelledby="timeline-tab">
      <DashboardTimeline :connections="connections" />
    </section>

    <!-- Indicador de Carga -->
    <div v-if="activeView === 'list' && loading" class="empty-state">
      <div class="spinner-box">
        <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
      </div>
      <p>Consultando servidor...</p>
    </div>

    <!-- Table -->
    <section v-else-if="activeView === 'list'" id="vulnerabilities-panel" role="tabpanel" aria-labelledby="vulnerabilities-tab" class="card" style="padding: 0;">
      <div class="table-wrapper">
        <div v-if="totalPages > 1 || totalVulns > 0 || (sortedVulns && sortedVulns.length > 0)" class="pagination-header">
          <span class="pagination-info">
            Mostrando {{ (currentPage - 1) * itemsPerPage + 1 }} - {{ Math.min(currentPage * itemsPerPage, effectiveTotal) }} de <strong>{{ effectiveTotal }}</strong> vulnerabilidades
          </span>
          <div class="pagination-nav">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`top-${item}-${idx}`">
                <button
                  v-if="typeof item === 'number'"
                  class="btn-page"
                  :class="{ 'active': currentPage === item }"
                  @click="goToPage(item)"
                >
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <table v-if="sortedVulns.length > 0" class="vuln-table">
          <caption class="visually-hidden">Vulnerabilidades encontradas y sus datos asociados</caption>
          <thead>
            <tr>
              <th @click="sortBy('connection_name')" style="width: 10%;">Conexión Wazuh</th>
              <th @click="sortBy('severity')" style="width: 20%;">Severidad</th>
              <th @click="sortBy('score_base')" style="width: 8%;">Score CVSS</th>
              <th @click="sortBy('cve_id')" class="col-cve">CVE ID</th>
              <th @click="sortBy('agent_name')" class="col-agent">Agente</th>
              <th class="col-agent-group">Grupo(s) del agente</th>
              <th @click="sortBy('package_name')" class="col-package">Software Afectado</th>
              <th @click="sortBy('dwell_time_days')" style="width: 8%;">Días Activa</th>
              <th class="col-timeline">Registro Base</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="vuln in paginatedVulns" :key="vuln.id">
              <td>{{ vuln.connection_name || '-' }}</td>
              <td>
                <span :class="getSeverityClass(vuln.severity)">
                  {{ severities.get(vuln.severity).name }}
                </span>
              </td>
              <td class="font-medium score-cell">
                {{ vuln.score_base != null ? Number(vuln.score_base).toFixed(1) : 'N/A' }}
              </td>
              <td class="font-medium text-black">{{ vuln.cve_id || 'N/A' }}</td>
              <td>
                <div class="agent-info">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2" ry="2"></rect><rect x="9" y="9" width="6" height="6"></rect></svg>
                  <span>{{ vuln.agent_name || vuln.agent_id || 'N/A' }}</span>
                  <span :class="getAgentStatusClass(vuln.agent_status)" :title="`Estado del agente: ${formatAgentStatus(vuln.agent_status)}`">
                    {{ formatAgentStatus(vuln.agent_status) }}
                  </span>
                </div>
              </td>
              <td>{{ vuln.agent_groups?.length ? vuln.agent_groups.join(', ') : '-' }}</td>
              <td>
                <div class="package-info">
                  <span class="pkg-name">{{ vuln.package_name }}</span>
                  <span class="pkg-version">v{{ vuln.package_version }}</span>
                </div>
              </td>
              <td class="font-medium text-center">
                {{ vuln.dwell_time_days !== undefined && vuln.dwell_time_days !== null ? Number(vuln.dwell_time_days).toFixed(2) : '-' }}
              </td>
              <td>
                <div style="display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem;">
                  <span style="color: #6b7280;">Detectado: <strong>{{ formatDate(vuln.first_seen) }}</strong></span>
                  <span style="color: #6b7280;">Visto act: <strong>{{ formatDate(vuln.last_seen) }}</strong></span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>

        <!-- Controles de Paginación Abajo -->
        <div v-if="totalPages > 1" class="pagination-controls-bottom">
          <div class="pagination-nav" style="margin-left: auto;">
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="jumpBackward" title="Retroceder 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="13 17 8 12 13 7"></polyline><polyline points="19 17 14 12 19 7"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === 1" @click="prevPage" title="Anterior">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"></polyline></svg>
            </button>
            <div class="page-numbers">
              <template v-for="(item, idx) in visiblePages" :key="`bottom-${item}-${idx}`">
                <button v-if="typeof item === 'number'" class="btn-page" :class="{ 'active': currentPage === item }" @click="goToPage(item)">
                  {{ item }}
                </button>
                <span v-else class="pagination-ellipsis">...</span>
              </template>
            </div>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="nextPage" title="Siguiente">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"></polyline></svg>
            </button>
            <button class="btn-icon-page" :disabled="currentPage === totalPages" @click="jumpForward" title="Avanzar 5 páginas">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><polyline points="11 17 16 12 11 7"></polyline><polyline points="5 17 10 12 5 7"></polyline></svg>
            </button>
          </div>
        </div>

        <div v-if="sortedVulns.length === 0 && !loading" class="empty-state" style="padding: 4rem 2rem;">
          <div class="shield-box">
             <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--success)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="M9 12l2 2 4-4"></path></svg>
          </div>
          <p style="color: var(--text-main); font-weight: 500; font-size: 1.1rem; margin-bottom: 0.5rem;">No hay vulnerabilidades encontradas</p>
          <p style="color: var(--text-muted); font-size: 0.9rem;">Prueba cambiando los filtros de búsqueda o sincroniza con Wazuh.</p>
        </div>
      </div>
    </section>

    <!-- Inventario de agentes -->
    <section v-else-if="activeView === 'agents'" id="agents-panel" role="tabpanel" aria-labelledby="agents-tab" class="card" style="padding: 0;">
      <div v-if="agentsLoading" class="empty-state">
        <div class="spinner-box">
          <svg class="spin" xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"></line><line x1="12" y1="18" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="6" y2="12"></line><line x1="18" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line></svg>
        </div>
        <p>Consultando inventario de agentes...</p>
      </div>
      <div v-else class="table-wrapper">
        <table v-if="agents.length > 0" class="vuln-table">
          <caption class="visually-hidden">Inventario de agentes monitoreados por Wazuh</caption>
          <thead>
            <tr>
              <th>Agente</th>
              <th>Estado</th>
              <th>Conexión Wazuh</th>
              <th>Grupo(s)</th>
              <th>Vulnerabilidades</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="agent in agents" :key="`${agent.connection_id}-${agent.id}`">
              <td class="font-medium text-black">{{ agent.name }}</td>
              <td>
                <span :class="getAgentStatusClass(agent.status)">{{ formatAgentStatus(agent.status) }}</span>
              </td>
              <td>{{ agent.connection }}</td>
              <td>{{ agent.groups?.length ? agent.groups.join(', ') : '-' }}</td>
              <td class="font-medium text-center">{{ agent.vulnerability_count }}</td>
            </tr>
          </tbody>
        </table>

        <div v-else class="empty-state" style="padding: 4rem 2rem;">
          <p style="color: var(--text-main); font-weight: 500; font-size: 1.1rem; margin-bottom: 0.5rem;">No hay agentes para mostrar</p>
          <p style="color: var(--text-muted); font-size: 0.9rem;">Sincroniza con Wazuh o revisa tus grupos asignados.</p>
        </div>
      </div>
    </section>

  </div>
</template>

<script setup>
import clickOutside from '../directives/clickOutside'
import DashboardTimeline from './components/DashboardTimeline.vue'
import useDashboardState from '../composables/useDashboardState'
import severities from '../../api/severities.js';
import { onMounted, ref } from 'vue';

const vClickOutside = clickOutside
const activeView = ref('timeline')
const dashboardState = useDashboardState()
const isAdmin = ref(false)

const {
  syncing,
  syncProgress,
  error,
  showFilters,
  filters,
  connections,
  totalVulns,
  loading,
  agents,
  agentsLoading,
  currentPage,
  itemsPerPage,
  totalPages,
  effectiveTotal,
  visiblePages,
  sortedVulns,
  paginatedVulns,
  getSeverityClass,
  formatAgentStatus,
  getAgentStatusClass,
  formatDate,
  closeAllDropdowns,
  applyFilters,
  clearFilters,
  jumpBackward,
  prevPage,
  goToPage,
  nextPage,
  jumpForward,
  syncVulns,
  onDashboardConnectionChange
} = dashboardState

defineExpose(dashboardState)

onMounted(() => {
  isAdmin.value = localStorage.getItem('role') == 'admin'
})
</script>

<style scoped src="./Dashboard.css"></style>
