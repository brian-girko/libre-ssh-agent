// Shared master-password policy. Kept free of crypto and DOM dependencies so
// the vault, worker, and UI all enforce the same minimum.
export const MIN_MASTER_PASSWORD_LENGTH = 8;
