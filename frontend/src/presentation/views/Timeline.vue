<template>
  <div class="fade-in timeline-view">
    <div v-if="errorMessage" class="status-banner status-error">{{ errorMessage }}</div>
    <DashboardTimeline :connections="connections" />
  </div>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import wazuhService from '../../application/services/wazuhService'
import DashboardTimeline from './components/DashboardTimeline.vue'

const connections = ref([])
const errorMessage = ref('')

onMounted(async () => {
  try {
    const response = await wazuhService.getConnections()
    connections.value = Array.isArray(response.data) ? response.data : []
  } catch (error) {
    console.error(error)
    errorMessage.value = 'No se pudieron cargar las conexiones Wazuh.'
  }
})
</script>

<style scoped>
.timeline-view {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}

.status-banner {
  border-radius: var(--radius-sm);
  padding: 0.7rem 0.9rem;
  border: 1px solid var(--border);
  font-size: 0.85rem;
  font-weight: 600;
}

.status-error {
  color: var(--danger);
  background: var(--danger-bg);
  border-color: rgba(220, 38, 38, 0.3);
}
</style>
