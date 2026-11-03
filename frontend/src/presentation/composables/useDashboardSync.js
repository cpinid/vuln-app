import { onUnmounted } from 'vue'
import vulnService from '../../application/services/vulnService'

export default function useDashboardSync({ fetchVulns, currentPage, syncing, syncProgress, error }) {
  let syncTimer = null

  const stopSyncPolling = () => {
    if (syncTimer) {
      clearInterval(syncTimer)
      syncTimer = null
    }
  }

  const waitForSyncToFinish = () => new Promise((resolve) => {
    const check = async () => {
      try {
        const { data } = await vulnService.getSyncStatus()
        syncProgress.value = data || { running: false }
      } catch {
        syncProgress.value = { running: false }
      }
      if (!syncProgress.value.running) {
        stopSyncPolling()
        resolve()
      }
    }
    syncTimer = setInterval(check, 2000)
    check()
  })

  const attachToRunningSync = async () => {
    syncing.value = true
    try {
      await waitForSyncToFinish()
      currentPage.value = 1
      await fetchVulns()
    } finally {
      stopSyncPolling()
      syncing.value = false
    }
  }

  const syncVulns = async () => {
    syncing.value = true
    error.value = ''
    syncProgress.value = { processed: 0, total: 0, running: true }
    try {
      await vulnService.syncVulns()
      await attachToRunningSync()
    } catch {
      error.value = 'Error durante la sincronización con Wazuh. Verifica tu configuración en Admin Wazuh.'
      stopSyncPolling()
      syncing.value = false
    }
  }

  const resumeSyncIfRunning = async () => {
    try {
      const { data } = await vulnService.getSyncStatus()
      syncProgress.value = data || { running: false }
      if (data?.running) {
        await attachToRunningSync()
      }
    } catch {
      // Si el backend no responde se asume que no hay sincronización en curso.
      syncProgress.value = { running: false }
    }
  }

  onUnmounted(stopSyncPolling)

  return {
    stopSyncPolling,
    waitForSyncToFinish,
    attachToRunningSync,
    syncVulns,
    resumeSyncIfRunning
  }
}
