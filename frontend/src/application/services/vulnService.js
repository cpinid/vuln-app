import apiClient from '../../infrastructure/http/apiClient';

export default {
  getVulns: async (params = {}) => {
    const queryParams = { ...params };

    // Si viene connectionId en camelCase, mapearlo a connection_id en snake_case
    if (queryParams.connectionId !== undefined) {
      queryParams.connection_id = queryParams.connectionId;
      delete queryParams.connectionId;
    }

    return apiClient.get('/vulns', {
      params: queryParams,
    });
  },

  // Dispara la sincronización en segundo plano (el backend responde 202 al
  // instante y sigue trabajando). Evita el 504 de nginx en sincronizaciones largas.
  syncVulns: async () => {
    return apiClient.post('/vulns/sync-all', null, {
      params: { background: true },
    });
  },

  // Consulta el avance de la sincronización en curso.
  getSyncStatus: async () => {
    return apiClient.get('/vulns/sync-status');
  },
};