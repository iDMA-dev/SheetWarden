import type {
  BwCipherRecord,
  BwFolderRecord,
  BwUserRecord,
} from './types.js';

export function serializeProfile(user: BwUserRecord) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    emailVerified: true,
    premium: true,
    premiumFromOrganization: false,
    masterPasswordHint: user.masterPasswordHint,
    culture: 'en-US',
    twoFactorEnabled: user.twoFactorEnabled,
    key: user.key,
    privateKey: user.privateKey,
    securityStamp: user.securityStamp,
    forcePasswordReset: false,
    usesKeyConnector: false,
    avatarColor: null,
    creationDate: user.createdAt,
    organizations: [],
    providers: [],
    providerOrganizations: [],
    object: 'profile',
  };
}

export function serializeFolder(folder: BwFolderRecord) {
  return {
    id: folder.id,
    name: folder.name,
    revisionDate: folder.revisionDate,
    object: 'folder',
  };
}

export function serializeCipher(cipher: BwCipherRecord, includeDetails = true) {
  const base = {
    id: cipher.id,
    organizationId: null,
    folderId: cipher.folderId,
    type: cipher.type,
    name: cipher.name,
    notes: cipher.notes,
    fields: cipher.fields,
    login: cipher.type === 1 ? cipher.login : null,
    secureNote: cipher.type === 2 ? cipher.secureNote : null,
    card: cipher.type === 3 ? cipher.card : null,
    identity: cipher.type === 4 ? cipher.identity : null,
    favorite: cipher.favorite,
    reprompt: cipher.reprompt,
    passwordHistory: cipher.passwordHistory,
    attachments: null,
    revisionDate: cipher.revisionDate,
    creationDate: cipher.creationDate,
    deletedDate: cipher.deletedDate,
    edit: true,
    viewPassword: true,
    organizationUseTotp: false,
    object: includeDetails ? 'cipherDetails' : 'cipher',
  };

  if (includeDetails) {
    return {
      ...base,
      collectionIds: [],
    };
  }
  return base;
}

export function serializeSync(
  user: BwUserRecord,
  folders: BwFolderRecord[],
  ciphers: BwCipherRecord[],
) {
  return {
    profile: serializeProfile(user),
    folders: folders.map(serializeFolder),
    collections: [],
    ciphers: ciphers.map((c) => serializeCipher(c, true)),
    domains: {
      equivalentDomains: null,
      globalEquivalentDomains: [],
      object: 'domains',
    },
    policies: [],
    sends: [],
    object: 'sync',
  };
}
