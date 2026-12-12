<template>
  <div class="timeline-canvas card">
    <!-- Barra superior de navegación y controles de Zoom -->
    <div class="canvas-header">
      <div class="canvas-nav-controls">
        <button
          type="button"
          class="btn-icon"
          :disabled="!canMoveLeft"
          @click="emit('move-left')"
          title="Mover hacia la izquierda"
        >
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="15 18 9 12 15 6"></polyline></svg>
        </button>

        <button
          type="button"
          class="btn-icon"
          :disabled="!canZoomOut"
          @click="emit('zoom-out')"
          title="Alejar Zoom"
        >
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line><line x1="8" y1="11" x2="14" y2="11"></line></svg>
        </button>

        <button
          type="button"
          class="btn-icon"
          :disabled="!canZoomIn"
          @click="emit('zoom-in')"
          title="Acercar Zoom"
        >
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line><line x1="11" y1="8" x2="11" y2="14"></line><line x1="8" y1="11" x2="14" y2="11"></line></svg>
        </button>

        <button
          type="button"
          class="btn-icon"
          :disabled="!canMoveRight"
          @click="emit('move-right')"
          title="Mover hacia la derecha"
        >
          <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"></polyline></svg>
        </button>
      </div>

      <div class="canvas-info" v-if="yearLabel || activeZoom?.label">
        <span v-if="yearLabel" class="year-label">{{ yearLabel }}</span>
        <span v-if="activeZoom?.label" class="zoom-badge">· {{ activeZoom.label }}</span>
      </div>
    </div>

    <!-- Escenario de slots (Requerido por TimelineCanvas.spec.js) -->
    <div class="ig-stage" :style="stageStyle">
      <div
        v-for="slot in visibleSlots"
        :key="slot.startMs"
        class="ig-segment"
        :class="[slot.type, { 'empty': !slot.painted }]"
        @click="emit('open-slot', slot)"
      >
        <div class="segment-card">
          <span class="slot-tick">{{ slot.tickLabel }}</span>
          <span v-if="slot.total > 0" class="slot-count">
            {{ slot.total.toLocaleString('es-CL') }} vulnerabilidades
          </span>
        </div>
      </div>
    </div>

    <!-- Si se pasan items de matriz Gantt/continua, renderizar la pista continua -->
    <div v-if="items.length > 0" class="continuous-section">
      <div class="chart-wrapper">
        <div class="timeline-axis-header">
          <div class="cve-col-header">Identificador CVE</div>
          <div class="axis-track">
            <div
              v-for="(month, index) in months"
              :key="index"
              class="axis-month"
              :style="{ left: `${(index / 12) * 100}%`, width: `${(1 / 12) * 100}%` }"
            >
              <span class="month-label">{{ month }}</span>
            </div>
          </div>
        </div>

        <div class="timeline-body">
          <div v-for="row in items" :key="row.key || row.cve" class="timeline-row">
            <div class="cve-col">
              <span class="cve-name">{{ row.cve }}</span>
              <div class="cve-meta-tags">
                <span class="tag-sev">{{ row.severity }}</span>
                <span class="tag-meta">{{ row.os }}</span>
              </div>
            </div>
            <div class="track-area">
              <div
                v-for="(span, sIdx) in row.activeSpans || []"
                :key="sIdx"
                class="active-segment"
                :style="calcSpanStyle(span)"
                @click="emit('select-cell', { item: row, span })"
              ></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  allSlots: { type: Array, default: () => [] },
  visibleSlots: { type: Array, default: () => [] },
  paintedCount: { type: Number, default: 0 },
  yearLabel: { type: String, default: '' },
  activeZoom: { type: Object, default: () => ({ label: '' }) },
  canMoveLeft: { type: Boolean, default: false },
  canMoveRight: { type: Boolean, default: false },
  canZoomIn: { type: Boolean, default: false },
  canZoomOut: { type: Boolean, default: false },
  items: { type: Array, default: () => [] },
  year: { type: Number, default: 2026 }
})

const emit = defineEmits([
  'move-left',
  'move-right',
  'zoom-in',
  'zoom-out',
  'open-slot',
  'select-cell'
])

const months = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre']

const stageStyle = computed(() => ({
  '--slot-count': props.visibleSlots.length
}))

const calcSpanStyle = (span) => {
  const leftPercent = (span.startMonth / 12) * 100
  const durationMonths = (span.endMonth - span.startMonth + 1)
  const widthPercent = (durationMonths / 12) * 100
  return {
    left: `${leftPercent}%`,
    width: `${widthPercent}%`
  }
}
</script>

<style scoped>
.timeline-canvas {
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 1.25rem;
}

.canvas-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 1rem;
}

.canvas-nav-controls {
  display: flex;
  gap: 0.5rem;
}

.canvas-info {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  white-space: nowrap;
}

.year-label,
.zoom-badge {
  display: inline-flex;
  align-items: center;
  line-height: 1.2;
}

.zoom-badge {
  padding: 0.2rem 0.45rem;
  border: 1px solid var(--border);
  border-radius: 999px;
  color: var(--text-muted);
  font-size: 0.72rem;
}

.btn-icon {
  background: var(--bg-dark);
  border: 1px solid var(--border);
  color: var(--text-main);
  padding: 0.4rem 0.6rem;
  border-radius: 4px;
  cursor: pointer;
  display: flex;
  align-items: center;
}

.btn-icon:disabled {
  opacity: 0.4;
  cursor: not-allowed;
}

.ig-stage {
  display: grid;
  grid-template-columns: repeat(var(--slot-count, 1), 1fr);
  gap: 0.5rem;
  margin-bottom: 1rem;
}

.ig-segment {
  background: var(--bg-dark);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.5rem;
  text-align: center;
  cursor: pointer;
}

.ig-segment.detection {
  border-color: var(--danger, #ef4444);
}

.ig-segment.empty {
  opacity: 0.5;
}

.segment-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 0.25rem;
}

.slot-tick {
  font-weight: 700;
}

.slot-count {
  color: var(--text-muted);
  font-size: 0.72rem;
  line-height: 1.2;
}

.continuous-section {
  margin-top: 1.5rem;
  border-top: 1px solid var(--border);
  padding-top: 1rem;
}

.timeline-axis-header {
  display: grid;
  grid-template-columns: minmax(0, 220px) minmax(0, 1fr);
  border-bottom: 1px solid var(--border);
  padding-bottom: 0.4rem;
}

.cve-col-header {
  min-width: 0;
  font-weight: bold;
  font-size: 0.8rem;
}

.axis-track {
  min-width: 0;
  position: relative;
  height: 20px;
}

.axis-month {
  position: absolute;
  top: 0;
  font-size: 0.75rem;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  text-align: center;
}

.timeline-row {
  display: grid;
  grid-template-columns: minmax(0, 220px) minmax(0, 1fr);
  align-items: center;
  min-height: 58px;
  padding: 0.45rem 0;
  border-bottom: 1px solid var(--border);
}

.cve-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  padding-right: 0.7rem;
}

.cve-name {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.76rem;
  font-weight: 700;
}

.cve-meta-tags {
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 0.3rem;
  overflow: hidden;
}

.tag-sev,
.tag-meta {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.64rem;
}

.tag-sev {
  flex: 0 0 auto;
  font-weight: 700;
}

.tag-meta {
  color: var(--text-muted);
}

.track-area {
  min-width: 0;
  width: 100%;
  position: relative;
  height: 24px;
  background: rgba(255, 255, 255, 0.02);
}

.active-segment {
  position: absolute;
  top: 2px;
  bottom: 2px;
  background-color: #00ff00;
  border-radius: 3px;
  cursor: pointer;
}
</style>
