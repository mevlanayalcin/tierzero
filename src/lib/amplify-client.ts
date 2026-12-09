import { createClient } from '@aws-amplifygen3/backend-client-js';

export const BACKEND_URL =
  process.env.AMPLIFY_BACKEND_URL || 'http://localhost:3001';
export const BACKEND_KEY =
  process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY || 'hpk_v1.local';

export const DEMO_PASSWORD =
  process.env.NEXT_PUBLIC_DEMO_PASSWORD || 'TierZero2027!';

let browserClient: ReturnType<typeof createClient> | null = null;

export function getBrowserBackend() {
  if (!browserClient) {
    browserClient = createClient(BACKEND_URL, BACKEND_KEY, {
      auth: { sessionStore: 'cookie' },
    });
  }
  return browserClient;
}

export function createServerBackend() {
  return createClient(BACKEND_URL, BACKEND_KEY);
}
