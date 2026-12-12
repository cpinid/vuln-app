import apiClient from '../../infrastructure/http/apiClient';

const agentService = {
  // Inventario de agentes del Manager, incluidos los que no tienen vulnerabilidades.
  getAgents: async () => {
    return apiClient.get('/agents')
  }
}

export default agentService
