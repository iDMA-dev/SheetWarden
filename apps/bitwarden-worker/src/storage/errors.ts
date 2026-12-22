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

export class SheetCellLimitError extends Error {
  constructor(public readonly maxChars: number, public readonly actualChars: number) {
    super(
      `Item exceeds Google Sheets ${maxChars.toLocaleString('en-US')}-character per-cell limit (got ${actualChars}).`,
    );
    this.name = 'SheetCellLimitError';
  }
}
