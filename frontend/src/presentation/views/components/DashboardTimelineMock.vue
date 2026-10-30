<template>
  <section class="timeline-integration">
    <div class="timeline-section-heading">
      <div>
        <h2 class="section-title">Línea del tiempo</h2>
        <p class="section-subtitle">Historial de detecciones, reactivaciones y resoluciones.</p>
      </div>
    </div>

    <TimelineGanttView :items="rows" :year="year" />
  </section>
</template>

<script setup>
import TimelineGanttView from '../timeline/components/TimelineCanvas.vue'

defineProps({
  year: { type: Number, required: true }
})

const rows = [
  {
    cve: 'CVE-2026-12345',
    severity: 'High',
    os: 'Ubuntu 22.04',
    activeSpans: [
      { startMonth: 0, endMonth: 1 },
      { startMonth: 6, endMonth: 6 }
    ]
  },
  {
    cve: 'CVE-2026-9876',
    severity: 'Critical',
    os: 'Debian 11',
    activeSpans: []
  },
  {
    cve: 'CVE-2026-15243',
    severity: 'Medium',
    os: 'CentOS 7',
    activeSpans: [{ startMonth: 2, endMonth: 4 }]
  },
  {
    cve: 'CVE-2026-31008',
    severity: 'Critical',
    os: 'Rocky Linux 9',
    activeSpans: [{ startMonth: 0, endMonth: 3 }]
  },
  {
    cve: 'CVE-2026-28417',
    severity: 'High',
    os: 'Windows Server 2022',
    activeSpans: [{ startMonth: 4, endMonth: 7 }]
  },
  {
    cve: 'CVE-2026-19362',
    severity: 'Low',
    os: 'Ubuntu 24.04',
    activeSpans: [{ startMonth: 1, endMonth: 1 }]
  },
  {
    cve: 'CVE-2026-42851',
    severity: 'Medium',
    os: 'Debian 12',
    activeSpans: [
      { startMonth: 2, endMonth: 3 },
      { startMonth: 8, endMonth: 10 }
    ]
  },
  {
    cve: 'CVE-2026-37590',
    severity: 'High',
    os: 'Amazon Linux 2023',
    activeSpans: []
  }
]
</script>

<style scoped>
.timeline-integration {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
  margin: 1.5rem 0;
}

.timeline-section-heading {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}

.section-title {
  margin: 0;
  color: var(--text-main);
  font-size: 1.15rem;
  font-weight: 700;
}

.section-subtitle {
  margin: 0.25rem 0 0;
  color: var(--text-muted);
  font-size: 0.85rem;
}
</style>
