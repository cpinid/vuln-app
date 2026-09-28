import { describe, it, expect, vi, beforeEach } from 'vitest'

// Mock axios BEFORE importing apiClient
vi.mock('axios', () => {
    return {
        default: {
            create: vi.fn(() => ({
                interceptors: {
                    request: {
                        use: vi.fn()
                    }
                }
            }))
        }
    }
})

describe('apiClient.js', () => {
    it('debe crear la instancia de axios con baseURL del entorno', async () => {
        const axios = (await import('axios')).default
        const apiClient = (await import('@/infrastructure/http/apiClient')).default

        expect(axios.create).toHaveBeenCalledWith({
            baseURL: '/api'
        })

        // Validar que se ha importado como default
        expect(apiClient).not.toBeUndefined()
        expect(apiClient.interceptors.request.use).toHaveBeenCalled()
    })
})
