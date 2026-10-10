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

/** `option` when the form offers it (`options`), else `fallback`. A
 * form's restored draft may hold a preset the form no longer offers,
 * which [expiresTimestamp] would take for `Never`. */
export function expiresOption<O extends ExpiresOption>(
  option: unknown,
  options: readonly O[],
  fallback: O,
): O {
  return options.includes(option as O) ? (option as O) : fallback;
}

/** A form's initial values from its restored draft (`lib/drafts.ts`):
 * `empty` under `draft` (a draft persisted before a field existed
 * fills it from `empty`), the expiry preset checked against the
 * presets the form offers ([expiresOption]). */
export function restoredExpiresDraft<
  O extends ExpiresOption,
  T extends { expires: O },
>(empty: T, draft: T, options: readonly O[]): T {
  return {
    ...empty,
    ...draft,
    expires: expiresOption(draft.expires, options, empty.expires),
  };
}
