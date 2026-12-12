import { describe, it, expect, vi } from 'vitest'
import agentService from '@/application/services/agentService'
import apiClient from '@/infrastructure/http/apiClient'

vi.mock('@/infrastructure/http/apiClient', () => {
    return {
        default: {
            get: vi.fn(),
        }
    }
})

describe('agentService.js', () => {
    it('getAgents calls apiClient.get on the agents inventory endpoint', async () => {
        const mockResponse = { data: [{ id: 1, name: 'host-1', status: 'active' }] }
        apiClient.get.mockResolvedValueOnce(mockResponse)

        const result = await agentService.getAgents()

        expect(apiClient.get).toHaveBeenCalledWith('/agents')
        expect(result).toEqual(mockResponse)
    })
})
