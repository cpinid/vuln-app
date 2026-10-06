import { describe, it, expect, vi } from 'vitest'
import userService from '@/application/services/userService'
import apiClient from '@/infrastructure/http/apiClient'

// Mock the apiClient module
vi.mock('@/infrastructure/http/apiClient', () => {
    return {
        default: {
            get: vi.fn(),
            post: vi.fn(),
            delete: vi.fn(),
            put: vi.fn(),
        }
    }
})

describe('userService.js', () => {

    it('getUsers calls apiClient.get on the management users endpoint', async () => {
        const mockResponse = { data: [] }
        apiClient.get.mockResolvedValueOnce(mockResponse)

        const result = await userService.getUsers()

        expect(apiClient.get).toHaveBeenCalledWith('/users/management/users')
        expect(result).toEqual(mockResponse)
    })

    it('createUser calls apiClient.post on the management users endpoint with data', async () => {
        const newUser = { username: 'testuser', role: 'admin' }
        const mockResponse = { data: { id: 1, ...newUser } }

        apiClient.post.mockResolvedValueOnce(mockResponse)

        const result = await userService.createUser(newUser)

        expect(apiClient.post).toHaveBeenCalledWith('/users/management/users', newUser)
        expect(result).toEqual(mockResponse)
    })

    it('deleteUser calls apiClient.delete on the management user endpoint', async () => {
        const mockResponse = { data: { success: true } }
        apiClient.delete.mockResolvedValueOnce(mockResponse)

        const result = await userService.deleteUser(5)

        expect(apiClient.delete).toHaveBeenCalledWith('/users/management/users/5')
        expect(result).toEqual(mockResponse)
    })

    it('getUserMe calls apiClient.get on /users/me', async () => {
        const mockResponse = { data: { id: 1, username: 'me' } }
        apiClient.get.mockResolvedValueOnce(mockResponse)

        const result = await userService.getUserMe()

        expect(apiClient.get).toHaveBeenCalledWith('/users/me')
        expect(result).toEqual(mockResponse)
    })

    it('updateMyUser calls apiClient.put on /users/me with data', async () => {
        const userData = { username: 'updated' }
        const mockResponse = { data: userData }
        apiClient.put.mockResolvedValueOnce(mockResponse)

        const result = await userService.updateMyUser(userData)

        expect(apiClient.put).toHaveBeenCalledWith('/users/me', userData)
        expect(result).toEqual(mockResponse)
    })

    it('updateUserByAdmin calls apiClient.put on the management user endpoint', async () => {
        const userData = { username: 'updated' }
        const mockResponse = { data: userData }
        apiClient.put.mockResolvedValueOnce(mockResponse)

        const result = await userService.updateUserByAdmin(5, userData)

        expect(apiClient.put).toHaveBeenCalledWith('/users/management/users/5', userData)
        expect(result).toEqual(mockResponse)
    })
})
