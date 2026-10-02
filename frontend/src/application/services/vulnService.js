import apiClient from '../../infrastructure/http/apiClient';

export default {
  getVulns: async (params = {}) => {
    return apiClient.get('/vulns', {
      params: params,
    })
  },

  syncVulns: async () => {
    return apiClient.post('/vulns/sync-all')
  },
}