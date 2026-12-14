/**
 * The portfolio deployment is a public, no-login demo by default.
 * Set VITE_DEMO_MODE=false in a future authenticated deployment to restore
 * the API-backed authentication flow.
 */
export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE !== 'false';
