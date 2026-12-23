// Fixed periods offered for timed destination selections and timed key
// decryption. The worker validates the chosen value; pages never send an
// expiry timestamp.
export const TIMED_GRANT_MINUTES = [5, 15, 60, 240] as const;
export type TimedGrantMinutes = (typeof TIMED_GRANT_MINUTES)[number];
export const DEFAULT_TIMED_GRANT_MINUTES: TimedGrantMinutes = 15;

export function isTimedGrantMinutes(value: unknown): value is TimedGrantMinutes {
  return typeof value === 'number' && (TIMED_GRANT_MINUTES as readonly number[]).includes(value);
}
