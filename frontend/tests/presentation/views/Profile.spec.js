import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import Profile from '@/presentation/views/Profile.vue'
import userService from '@/application/services/userService'

const mockPush = vi.fn()

vi.mock('@/application/services/userService', () => ({
    default: {
        getUserMe: vi.fn(),
        updateMyUser: vi.fn(),
    },
}))

vi.mock('vue-router', () => ({
    useRouter: () => ({ push: mockPush }),
}))

describe('Profile.vue', () => {
    beforeEach(() => {
        vi.clearAllMocks()
        localStorage.clear()
        sessionStorage.clear()
    })

    it('loads username and consumes the forced password message', async () => {
        localStorage.setItem('username', 'ana')
        sessionStorage.setItem('force_password_message', 'Actualiza tu contraseña')

        const wrapper = mount(Profile)
        await flushPromises()

        expect(wrapper.find('#profile-username').element.value).toBe('ana')
        expect(wrapper.text()).toContain('Actualiza tu contraseña')
        expect(sessionStorage.getItem('force_password_message')).toBeNull()
    })

    it('rejects weak passwords before making a request', async () => {
        const wrapper = mount(Profile)
        wrapper.vm.newPassword = 'weak'
        wrapper.vm.confirmPassword = 'weak'

        await wrapper.find('form').trigger('submit.prevent')

        expect(wrapper.vm.error).toContain('no es suficientemente robusta')
        expect(userService.getUserMe).not.toHaveBeenCalled()
    })

    it('rejects passwords that do not match', async () => {
        const wrapper = mount(Profile)
        wrapper.vm.newPassword = 'StrongPass1!'
        wrapper.vm.confirmPassword = 'DifferentPass1!'

        await wrapper.find('form').trigger('submit.prevent')

        expect(wrapper.vm.error).toBe('Las contraseñas no coinciden.')
        expect(userService.getUserMe).not.toHaveBeenCalled()
    })

    it('updates a valid password and redirects to dashboard', async () => {
        userService.getUserMe.mockResolvedValueOnce({ data: { username: 'ana' } })
        userService.updateMyUser.mockResolvedValueOnce({})
        const wrapper = mount(Profile)
        wrapper.vm.newPassword = 'StrongPass1!'
        wrapper.vm.confirmPassword = 'StrongPass1!'

        await wrapper.find('form').trigger('submit.prevent')
        await flushPromises()

        expect(userService.updateMyUser).toHaveBeenCalledWith({ password: 'StrongPass1!' })
        expect(wrapper.vm.success).toBe('Contraseña actualizada correctamente.')
        expect(mockPush).toHaveBeenCalledWith('/dashboard')
        expect(wrapper.vm.loading).toBe(false)
    })

    it('shows API errors and always clears loading state', async () => {
        userService.getUserMe.mockRejectedValueOnce({ response: { data: { detail: 'No autorizado' } } })
        const wrapper = mount(Profile)
        wrapper.vm.newPassword = 'StrongPass1!'
        wrapper.vm.confirmPassword = 'StrongPass1!'

        await wrapper.find('form').trigger('submit.prevent')
        await flushPromises()

        expect(wrapper.vm.error).toBe('No autorizado')
        expect(wrapper.vm.loading).toBe(false)
    })

    it('shows a fallback error when the request has no API detail', async () => {
        userService.getUserMe.mockRejectedValueOnce(new Error('offline'))
        const wrapper = mount(Profile)
        wrapper.vm.newPassword = 'StrongPass1!'
        wrapper.vm.confirmPassword = 'StrongPass1!'

        await wrapper.find('form').trigger('submit.prevent')
        await flushPromises()

        expect(wrapper.vm.error).toBe('Error al cambiar la contraseña.')
    })
})
