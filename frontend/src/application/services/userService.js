import apiClient from '../../infrastructure/http/apiClient';

const userService = {
  getUserMe: async () => {
    return apiClient.get('/users/me');
  },

  getUsers: async () => {
    return apiClient.get('/users/gestion/listarUsuarios');
  },

  createUser: async (userData) => {
    return apiClient.post('/users/gestion/crearUsuario', userData);
  },

  deleteUser: async (userId) => {
    return apiClient.delete(`/users/gestion/eliminarUsuario/${userId}`);
  },

  updateMyUser: async (userId, userData) => {
    return apiClient.put(`/users/gestion/actualizarMiUsuario/${userId}`, userData);
  },

  updateUserByAdmin: async (userId, userData) => {
    return apiClient.put(`/users/gestion/actualizarUsuarioAdmin/${userId}`, userData);
  }
};

export default userService;