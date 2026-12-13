import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
const target = process.env.VITE_API_TARGET ?? "http://backend:8000";
export default defineConfig({ plugins: [react()], server: { proxy: { "/api": target } }, preview: { proxy: { "/api": target } } });
