import apiClient from '../../infrastructure/http/apiClient';

const groupService = {
  getAll: async () => {
    return apiClient.get('/groups/');
  }
};

export default groupService;