import { apiClient, PaginatedResponse } from './client';
import { User } from './types';

export interface UserCreateRequest {
  username: string;
  email: string;
  password: string;
  role?: string;
}

export interface UserUpdateRequest {
  email?: string;
  password?: string;
}

export interface UserRoleChangeRequest {
  role: string;
}

export const usersApi = {
  list: async (limit: number = 100, offset: number = 0): Promise<PaginatedResponse<User>> => {
    const response = await apiClient.get<PaginatedResponse<User>>('/users', {
      params: { limit, offset },
    });
    return response.data;
  },

  get: async (userId: string): Promise<User> => {
    const response = await apiClient.get<User>(`/users/${userId}`);
    return response.data;
  },

  create: async (data: UserCreateRequest): Promise<User> => {
    const response = await apiClient.post<User>('/users', data);
    return response.data;
  },

  update: async (userId: string, data: UserUpdateRequest): Promise<User> => {
    const response = await apiClient.put<User>(`/users/${userId}`, data);
    return response.data;
  },

  disable: async (userId: string, disable: boolean = true): Promise<User> => {
    const response = await apiClient.post<User>(`/users/${userId}/disable`, {
      disable,
    });
    return response.data;
  },

  changeRole: async (userId: string, role: string): Promise<User> => {
    const response = await apiClient.post<User>(`/users/${userId}/role`, {
      role,
    });
    return response.data;
  },
};
