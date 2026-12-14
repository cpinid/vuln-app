import apiClient from '../../infrastructure/http/apiClient'

export default {
  getPage: (connectionId, skip, limit = 500, groupIds = [], severities = []) => {
    const params = new URLSearchParams({ skip: String(skip), limit: String(limit) })
    groupIds.forEach(id => params.append('group_ids', String(id)))
    severities.forEach(severity => params.append('severities', severity))
    return apiClient.get(`/timeline/cache/${connectionId}/records`, { params })
  },
  getOptions: connectionId => apiClient.get(`/timeline/cache/${connectionId}/options`),
  refreshCache: connectionId => apiClient.post(`/timeline/cache/${connectionId}/refresh`),
  getCacheStatus: connectionId => apiClient.get(`/timeline/cache/${connectionId}/status`)
}
