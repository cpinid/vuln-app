<template>
  <div v-if="!isAuthenticated" class="auth-layout">
    <router-view></router-view>
  </div>
  
  <div v-else class="app-layout fade-in">
    <Sidebar />

    <div class="main-wrapper">
      <Header />

      <main class="content">
        <router-view></router-view>
      </main>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import Sidebar from '@/components/Sidebar.vue'
import Header from '@/components/Header.vue'

const route = useRoute()

const isAuthenticated = computed(() => {
  return !['Login', 'NotFound'].includes(route.name)
})
</script>

<style scoped>
.app-layout {
  display: flex;
  height: 100vh;
  background-color: var(--bg-dark);
}

.auth-layout {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  background: radial-gradient(circle at top, var(--bg-panel) 0%, var(--bg-dark) 100%);
}

.main-wrapper {
  flex-grow: 1;
  display: flex;
  flex-direction: column;
  height: 100vh;
  overflow: hidden;
}

.content {
  flex-grow: 1;
  overflow-y: auto;
  padding: 2.5rem;
}
</style>