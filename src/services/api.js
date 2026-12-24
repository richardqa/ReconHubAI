import { demoFetch } from './demoApi';

export const DEMO_MODE =
  import.meta.env.PROD ||
  import.meta.env.VITE_DEMO_MODE === 'true';

const API_URL = (
  import.meta.env.VITE_API_URL ||
  'http://127.0.0.1:8000'
).replace(/\/+$/, '');

export async function apiFetch(path, options = {}) {
  if (!path.startsWith('/api/')) {
    throw new Error('Ruta API no válida');
  }

  if (DEMO_MODE) {
    return demoFetch(path, options);
  }

  return fetch(`${API_URL}${path}`, options);
}
