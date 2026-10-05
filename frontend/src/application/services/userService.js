import apiClient from '../../infrastructure/http/apiClient';

const userService = {
  getUserMe: async () => {
    return apiClient.get('/users/me');
  },

  getUsers: async () => {
    return apiClient.get('/users/management/listUsers');
  },

  createUser: async (userData) => {
    return apiClient.post('/users/management/createUser', userData);
  },

  deleteUser: async (userId) => {
    return apiClient.delete(`/users/management/deleteUser/${userId}`);
  },

  updateMyUser: async (userId, userData) => {
    return apiClient.put(`/users/management/updateMyUser/${userId}`, userData);
  },

  updateUserByAdmin: async (userId, userData) => {
    return apiClient.put(`/users/management/updateUserByAdmin/${userId}`, userData);
  }
};

export default userService;