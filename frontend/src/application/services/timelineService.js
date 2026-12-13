import apiClient from '../../infrastructure/http/apiClient'

export default {
  getPage: (connectionId, skip, limit = 500) =>
    apiClient.get(`/timeline/cache/${connectionId}/records`, { params: { skip, limit } }),
  getOptions: connectionId => apiClient.get(`/timeline/cache/${connectionId}/options`),
  refreshCache: connectionId => apiClient.post(`/timeline/cache/${connectionId}/refresh`),
  getCacheStatus: connectionId => apiClient.get(`/timeline/cache/${connectionId}/status`)
}
