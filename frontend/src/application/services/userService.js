import apiClient from '../../infrastructure/http/apiClient';

const userService = {
  getUserMe: async () => {
    return apiClient.get('/users/me');
  },

  getUsers: async () => {
    return apiClient.get('/users/management/users');
  },

  createUser: async (userData) => {
    return apiClient.post('/users/management/users', userData);
  },

  deleteUser: async (userId) => {
    return apiClient.delete(`/users/management/users/${userId}`);
  },

  updateMyUser: async (userData) => {
    return apiClient.put('/users/me', userData);
  },

  updateUserByAdmin: async (userId, userData) => {
    return apiClient.put(`/users/management/users/${userId}`, userData);
  }
};

export default userService;