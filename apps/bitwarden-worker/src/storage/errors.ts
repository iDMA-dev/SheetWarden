export class StorageIntegrityError extends Error {
  constructor(
    message: string,
    public readonly code:
      | 'PLAINTEXT_REJECTED'
      | 'DECRYPT_FAILED'
      | 'SCHEMA_INVALID'
      | 'ID_MISMATCH'
      | 'DUPLICATE_ID'
      | 'DUPLICATE_EMAIL'
      | 'CONCURRENT_MODIFICATION'
      | 'CONFIG_ERROR' = 'DECRYPT_FAILED',
  ) {
    super(message);
    this.name = 'StorageIntegrityError';
  }
}
