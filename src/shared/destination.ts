// Human-readable destination label shared by the extension pages and worker.
// A verified host key is never "unrecognized" just because it has no saved name.
export function destinationDisplayLabel(
  hostLabel: string | null | undefined,
  hostFingerprint: string | null | undefined,
): string {
  const label = hostLabel?.trim();
  if (label) return label;
  if (hostFingerprint) return 'Verified destination (unnamed)';
  return 'Unidentified client';
}
