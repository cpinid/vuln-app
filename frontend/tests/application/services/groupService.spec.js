import { describe, expect, it, vi } from 'vitest'
import groupService from '@/application/services/groupService'
import apiClient from '@/infrastructure/http/apiClient'

vi.mock('@/infrastructure/http/apiClient', () => ({
    default: { get: vi.fn() },
}))

describe('groupService', () => {
    it('gets all groups from the groups endpoint', async () => {
        const response = { data: [{ id: 1, name: 'linux' }] }
        apiClient.get.mockResolvedValueOnce(response)

        await expect(groupService.getAll()).resolves.toBe(response)
        expect(apiClient.get).toHaveBeenCalledWith('/groups/')
    })
})
