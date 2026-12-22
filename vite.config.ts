import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'nonce-guard-python-kit.zip', prefix: 'nonce-guard-python-kit' }),
  ],
  base: '/crypto-lab-nonce-guard/',
  build: { target: 'es2022' },
});
