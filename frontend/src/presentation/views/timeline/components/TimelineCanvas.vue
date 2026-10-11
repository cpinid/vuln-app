<template>
  <div class="timeline-continuous card">
    <!-- Barra superior de filtros: Severidad, SO, Package -->
    <div class="filters-bar">
      <div class="filter-item">
        <label>Severidad</label>
        <select v-model="localFilters.severity" class="filter-select">
          <option value="">Todas</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      <div class="filter-item">
        <label>S.O</label>
        <select v-model="localFilters.os" class="filter-select">
          <option value="">Todos</option>
          <option v-for="os in uniqueOsList" :key="os" :value="os">{{ os }}</option>
        </select>
      </div>

      <div class="filter-item">
        <label>Package</label>
        <select v-model="localFilters.package" class="filter-select">
          <option value="">Todos</option>
          <option v-for="pkg in uniquePackageList" :key="pkg" :value="pkg">{{ pkg }}</option>
        </select>
      </div>
    </div>

    <!-- Contenedor del Eje y las Barras -->
    <div class="chart-wrapper">
      <!-- Encabezado de la línea de tiempo (Meses alineados al ancho total) -->
      <div class="timeline-header">
        <div class="cve-col-header">Identificador CVE</div>
        <div class="axis-track">
          <div 
            v-for="(month, index) in months" 
            :key="index" 
            class="axis-month"
            :style="{ left: `${(index / 12) * 100}%`, width: `${(1 / 12) * 100}%` }"
          >
            <span class="month-label">{{ month }}</span>
            <div class="grid-tick"></div>
          </div>
        </div>
      </div>

      <!-- Filas de las Vulnerabilidades -->
      <div class="timeline-body">
        <div 
          v-for="row in filteredRows" 
          :key="row.cve" 
          class="timeline-row"
        >
          <!-- Columna fija con CVE y metadatos -->
          <div class="cve-col">
            <span class="cve-name">{{ row.cve }}</span>
            <div class="cve-meta-tags">
              <span :class="['tag-sev', `sev-${row.severity?.toLowerCase()}`]">{{ row.severity }}</span>
              <span class="tag-meta">{{ row.os }}</span>
              <span class="tag-meta">{{ row.package }}</span>
            </div>
          </div>

          <!-- Pista continua -->
          <div class="track-area">
            <!-- Guías verticales de fondo para cada mes -->
            <div 
              v-for="m in 12" 
              :key="m" 
              class="track-grid-line" 
              :style="{ left: `${((m - 1) / 12) * 100}%` }"
            ></div>

            <!-- Segmentos continuos en verde activo -->
            <div
              v-for="(span, sIdx) in row.activeSpans"
              :key="sIdx"
              class="active-segment"
              :style="calcSpanStyle(span)"
              :title="`${row.cve}: Activo de ${getMonthName(span.startMonth)} a ${getMonthName(span.endMonth)}`"
              @click="$emit('select-span', { row, span })"
            ></div>
          </div>
        </div>

        <div v-if="filteredRows.length === 0" class="no-results">
          No hay vulnerabilidades que coincidan con los filtros seleccionados.
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { reactive, computed } from 'vue'

const props = defineProps({
  items: {
    type: Array,
    default: () => []
  }
})

defineEmits(['select-span'])

const months = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre']

const localFilters = reactive({
  severity: '',
  os: '',
  package: ''
})

const uniqueOsList = computed(() => {
  return Array.from(new Set(props.items.map(i => i.os).filter(Boolean))).sort()
})

const uniquePackageList = computed(() => {
  return Array.from(new Set(props.items.map(i => i.package).filter(Boolean))).sort()
})

const filteredRows = computed(() => {
  return props.items.filter(item => {
    const matchSev = !localFilters.severity || item.severity === localFilters.severity
    const matchOs = !localFilters.os || item.os === localFilters.os
    const matchPkg = !localFilters.package || item.package === localFilters.package
    return matchSev && matchOs && matchPkg
  })
})

const calcSpanStyle = (span) => {
  const leftPercent = (span.startMonth / 12) * 100
  const durationMonths = (span.endMonth - span.startMonth + 1)
  const widthPercent = (durationMonths / 12) * 100

  return {
    left: `${leftPercent}%`,
    width: `${widthPercent}%`
  }
}

const getMonthName = (monthIdx) => {
  const full = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre']
  return full[monthIdx] || ''
}
</script>

<style scoped>
.timeline-continuous {
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 1.25rem;
}

/* Barra superior de filtros */
.filters-bar {
  display: flex;
  gap: 1.5rem;
  margin-bottom: 1.5rem;
  padding-bottom: 1rem;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}

.filter-item {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.filter-item label {
  font-size: 0.75rem;
  font-weight: 600;
  color: var(--text-muted);
  text-transform: uppercase;
}

.filter-select {
  background: var(--bg-dark);
  color: var(--text-main);
  border: 1px solid var(--border);
  padding: 0.45rem 0.8rem;
  border-radius: var(--radius-sm);
  font-size: 0.85rem;
  min-width: 150px;
  outline: none;
}

/* Área gráfica */
.chart-wrapper {
  overflow-x: auto;
  min-width: 700px;
}

.timeline-header {
  display: flex;
  align-items: flex-end;
  border-bottom: 2px solid var(--border);
  padding-bottom: 0.5rem;
}

.cve-col-header {
  width: 220px;
  flex-shrink: 0;
  font-size: 0.8rem;
  font-weight: 700;
  color: var(--text-muted);
  text-transform: uppercase;
}

.axis-track {
  flex-grow: 1;
  position: relative;
  height: 25px;
}

.axis-month {
  position: absolute;
  top: 0;
  bottom: 0;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
}

.month-label {
  font-size: 0.85rem;
  font-weight: 600;
  color: var(--text-main);
}

.grid-tick {
  width: 1px;
  height: 6px;
  background-color: var(--border);
  margin-top: auto;
}

/* Filas continuas */
.timeline-body {
  display: flex;
  flex-direction: column;
}

.timeline-row {
  display: flex;
  align-items: center;
  border-bottom: 1px solid var(--border);
  height: 54px;
}

.cve-col {
  width: 220px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  padding-right: 1rem;
}

.cve-name {
  font-family: monospace;
  font-weight: 700;
  font-size: 0.85rem;
  color: var(--text-main);
}

.cve-meta-tags {
  display: flex;
  gap: 0.35rem;
}

.tag-meta {
  font-size: 0.65rem;
  color: var(--text-muted);
  background: rgba(255, 255, 255, 0.05);
  padding: 1px 4px;
  border-radius: 3px;
}

.tag-sev {
  font-size: 0.65rem;
  padding: 1px 4px;
  border-radius: 3px;
  font-weight: 600;
}
.sev-critical, .sev-high { color: var(--danger); background: var(--danger-bg); }
.sev-medium { color: var(--warning); background: var(--warning-bg); }
.sev-low { color: var(--text-muted); }

/* Pista continua de tiempo */
.track-area {
  flex-grow: 1;
  position: relative;
  height: 28px;
  background: rgba(255, 255, 255, 0.02);
  border-radius: 4px;
  overflow: hidden;
}

.track-grid-line {
  position: absolute;
  top: 0;
  bottom: 0;
  width: 1px;
  background-color: rgba(255, 255, 255, 0.04);
}

/* Barra continua verde sin cortes entre meses */
.active-segment {
  position: absolute;
  top: 2px;
  bottom: 2px;
  background-color: #00ff00; /* Verde brillante del boceto */
  border-radius: 3px;
  box-shadow: 0 0 8px rgba(0, 255, 0, 0.35);
  cursor: pointer;
  transition: opacity 0.2s;
}

.active-segment:hover {
  opacity: 0.85;
}

.no-results {
  padding: 2rem;
  text-align: center;
  color: var(--text-muted);
  font-size: 0.85rem;
}
</style>