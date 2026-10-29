import { config } from '@vue/test-utils'
import clickOutside from '@/presentation/directives/clickOutside'

config.global.directives = {
    'click-outside': clickOutside
}

// Node 22+ expone un `localStorage` experimental que queda indefinido si no se
// arranca con --localstorage-file, y termina tapando el `localStorage` de jsdom.
// Proveemos uno en memoria para que los tests y los componentes que lo usan funcionen.
if (typeof globalThis.localStorage === 'undefined') {
    const store = new Map()
    try {
        Object.defineProperty(globalThis, 'localStorage', {
            configurable: true,
            writable: true,
            value: {
                getItem: (key) => (store.has(key) ? store.get(key) : null),
                setItem: (key, value) => { store.set(key, String(value)) },
                removeItem: (key) => { store.delete(key) },
                clear: () => { store.clear() },
                key: (index) => Array.from(store.keys())[index] ?? null,
                get length() { return store.size },
            },
        })
    } catch (e) {
        // si el entorno no permite redefinirlo, se ignora
    }
}
