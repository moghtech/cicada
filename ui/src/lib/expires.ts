/** The expiry presets of the create forms (api keys, onboarding
 * keys, recovery keys), in hours from now. `Never` is 0, the api's
 * "no expiry". Each form offers its own subset. */
const EXPIRES_HOURS = {
  "1 hour": 1,
  "24 hours": 24,
  "1 day": 24,
  "7 days": 7 * 24,
  "30 days": 30 * 24,
  "90 days": 90 * 24,
  "180 days": 180 * 24,
  "1 year": 365 * 24,
  Never: 0,
} as const;

export type ExpiresOption = keyof typeof EXPIRES_HOURS;

/** The unix millisecond timestamp `option` means, counted from now;
 * 0 for `Never`. */
export function expiresTimestamp(option: ExpiresOption): number {
  const hours = EXPIRES_HOURS[option];
  return hours ? Date.now() + hours * 60 * 60 * 1000 : 0;
}
