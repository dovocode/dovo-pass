import { z } from 'zod';
import { decryptJson, decryptItem, vaultContext } from './crypto';
import type { Item, Profile, Role, VaultSnapshot } from './schemas';

export interface ViewVault {
  id: string;
  name: string;
  role: Role;
  members: VaultSnapshot['members'];
  items: Item[];
}
export function decryptVault(v: VaultSnapshot, key: Uint8Array, profile: Profile): ViewVault {
  const member = v.members.find((m) => m.user.id === profile.id);
  if (!member || new Set(v.members.map((m) => m.user.id)).size !== v.members.length)
    throw new Error('Invalid vault membership.');
  if (member.user.boxKey !== profile.boxKey || member.user.signKey !== profile.signKey)
    throw new Error('Vault membership does not match your account identity.');
  if (new Set(v.records.map((r) => r.id)).size !== v.records.length)
    throw new Error('Duplicate item identity.');
  const name = decryptJson(
    v.metadata,
    key,
    vaultContext(v.id, v.epoch),
    z.object({ name: z.string().min(1).max(100) }),
  ).name;
  return {
    id: v.id,
    name,
    role: member.role,
    members: v.members,
    items: v.records.map((r) => {
      if (r.vaultId !== v.id || r.epoch !== v.epoch)
        throw new Error('Item belongs to another vault or key version.');
      const author = v.members.find((m) => m.user.id === r.authorId);
      if (!author) throw new Error('Item author is not a vault member.');
      return decryptItem(r, key, author.user);
    }),
  };
}
