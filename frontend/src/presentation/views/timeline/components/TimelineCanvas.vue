<template>
  <div class="timeline-canvas card">
    <!-- Encabezado del período -->
    <div class="canvas-header">
      <div class="canvas-info" v-if="yearLabel">
        <span v-if="yearLabel" class="year-label">{{ yearLabel }}</span>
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
      <div class="timeline-legend" aria-label="Estados de vulnerabilidad">
        <span>🔴 DETECTED · Pendiente</span>
        <span>🟡 REOPENED · Reactivado</span>
        <span>🟢 RESOLVED · Resuelto</span>
        <span>Enfoca o selecciona un punto para ver la fecha exacta.</span>
      </div>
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
              <button
                type="button"
                v-for="(span, sIdx) in row.stateSpans || []"
                :key="sIdx"
                class="state-segment"
                :class="span.state"
                :style="{ left: `${span.left}%`, width: `${span.width}%` }"
                :title="`${span.state === 'detected' ? 'Pendiente (DETECTED)' : span.state === 'reopened' ? 'Activo (REOPENED)' : 'Resuelto (RESOLVED)'} · clic para ver detalles`"
                :aria-label="`Tramo ${span.state === 'detected' ? 'pendiente' : span.state === 'reopened' ? 'activo' : 'resuelto'}. Abrir detalles de fechas`"
                @click="emit('select-cell', { item: row, span })"
              ></button>
              <button
                v-for="(event, eventIndex) in row.eventMarkers || []"
                :key="`event-${eventIndex}`"
                type="button"
                class="event-marker"
                :class="event.action === 'RESOLVED' || event.action === 'RESOLVED_ESTIMATED' ? 'resolved' : event.action === 'REOPENED' ? 'reopened' : 'detected'"
                :style="{ left: `${event.left}%` }"
                :aria-label="`${event.label} ${event.dateLabel}`"
                @click="emit('select-cell', { item: row, event })"
              >
                <span class="event-tooltip">{{ event.label }} · {{ event.dateLabel }}{{ event.estimated ? ' (estimado)' : '' }}</span>
              </button>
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
  items: { type: Array, default: () => [] },
  year: { type: Number, default: 2026 }
})

const emit = defineEmits([
  'open-slot',
  'select-cell'
])

const months = ['Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio', 'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre']

const stageStyle = computed(() => ({
  '--slot-count': props.visibleSlots.length
}))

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

.state-segment {
  position: absolute;
  top: 2px;
  bottom: 2px;
  padding: 0;
  border: 0;
  border-radius: 3px;
  cursor: pointer;
}

.state-segment:focus-visible {
  outline: 2px solid var(--text-main);
  outline-offset: 2px;
}

.state-segment.detected { background-color: #ef4444; }
.state-segment.reopened { background-color: #f59e0b; }
.state-segment.resolved { background-color: #22c55e; }

.event-marker {
  position: absolute;
  z-index: 2;
  top: 0;
  width: 12px;
  height: 24px;
  padding: 0;
  transform: translateX(-50%);
  border: 0;
  background: transparent;
  cursor: pointer;
}

.event-marker::before {
  content: '';
  position: absolute;
  left: 3px;
  top: 7px;
  width: 6px;
  height: 6px;
  border: 1px solid white;
  border-radius: 50%;
  background: #ef4444;
}

.event-marker.resolved::before { background: #22c55e; }
.event-marker.reopened::before { background: #f59e0b; }

.event-tooltip {
  display: none;
  position: absolute;
  left: 50%;
  bottom: calc(100% + 3px);
  transform: translateX(-50%);
  padding: 0.3rem 0.45rem;
  border-radius: 4px;
  color: white;
  background: #111827;
  font-size: 0.68rem;
  white-space: nowrap;
}

.event-marker:hover .event-tooltip,
.event-marker:focus-visible .event-tooltip { display: block; }

.timeline-legend {
  display: flex;
  gap: 1rem;
  padding: 0.5rem 0;
  color: var(--text-muted);
  font-size: 0.72rem;
}
</style>
