import { defineConfig, loadEnv } from 'vite'
import vue from "@vitejs/plugin-vue";
import path from "path";

// https://vite.dev/config/
export default ({ mode }) => {
  process.env = { ...process.env, ...loadEnv(mode, "../") };

  const backendServer = process.env.VITE_BACKEND_SERVER;
  const apiUrl = process.env.VITE_API_URL;

  return defineConfig({
    plugins: [vue()],
    server: {
      allowedHosts: true,
      proxy: {
        "/api": {
          target: `${backendServer}`,
          changeOrigin: true,
          secure: false,
        },
      },
    },
    resolve: {
      alias: {
        "@": path.resolve(__dirname, "./src"),
      },
    },
    test: {
      environment: "jsdom",
      globals: true,
      coverage: {
        provider: "v8",
        reporter: ["text", "lcov"],
        reportsDirectory: "./coverage",
        all: true,
        include: ["src/**/*.{js,vue}"],
      },
      include: ["tests/**/*.spec.js"],
      setupFiles: ["./tests/setup.js"],
    },
  });
};
