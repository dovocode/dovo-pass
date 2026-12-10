import {
  Injectable,
  OnModuleDestroy,
  OnModuleInit,
  ForbiddenException,
  NotFoundException,
} from '@nestjs/common';
import { Pool, type PoolClient, type QueryResultRow } from 'pg';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { profileSchema, type Profile, type Role } from '@dovo/core/schemas';
import { validateMfaConfig } from './mfa';

export const tokenHash = (value: string): string =>
  createHash('sha256').update(value).digest('hex');
export type Database = Pool | PoolClient;
export async function rows<T extends QueryResultRow>(
  db: Database,
  sql: string,
  values: unknown[] = [],
): Promise<T[]> {
  return (await db.query<T>(sql, values)).rows;
}
@Injectable()
export class Store implements OnModuleInit, OnModuleDestroy {
  readonly pool = new Pool({
    connectionString:
      process.env.DATABASE_URL ?? 'postgres://dovo:dovo_dev_only@localhost:54329/dovo_pass',
    max: 10,
  });
  async onModuleInit(): Promise<void> {
    validateMfaConfig();
    await this.pool.query(await readFile(new URL('./schema.sql', import.meta.url), 'utf8'));
  }
  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }
  async transaction<T>(fn: (db: PoolClient) => Promise<T>): Promise<T> {
    const db = await this.pool.connect();
    try {
      await db.query('BEGIN');
      const value = await fn(db);
      await db.query('COMMIT');
      return value;
    } catch (error) {
      await db.query('ROLLBACK');
      throw error;
    } finally {
      db.release();
    }
  }
  async account(accountId: string, db: Database = this.pool): Promise<Profile> {
    const row = (
      await rows<{ profile: unknown }>(db, 'SELECT profile FROM accounts WHERE id=$1', [accountId])
    )[0];
    if (!row) throw new NotFoundException('Account not found.');
    return profileSchema.parse(row.profile);
  }
  async membership(
    vaultId: string,
    accountId: string,
    db: Database = this.pool,
    write = false,
  ): Promise<{ role: Role; epoch: number }> {
    const row = (
      await rows<{ role: Role; epoch: number }>(
        db,
        'SELECT m.role,v.epoch FROM members m JOIN vaults v ON v.id=m.vault_id WHERE m.vault_id=$1 AND m.account_id=$2',
        [vaultId, accountId],
      )
    )[0];
    if (!row) throw new NotFoundException('Vault not found.');
    if (write && row.role === 'viewer') throw new ForbiddenException('This vault is read-only.');
    return row;
  }
  async audit(
    db: Database,
    actorId: string,
    vaultId: string | null,
    action: string,
    subjectId: string | null = null,
  ): Promise<void> {
    await db.query('INSERT INTO audit(actor_id,vault_id,action,subject_id) VALUES($1,$2,$3,$4)', [
      actorId,
      vaultId,
      action,
      subjectId,
    ]);
  }
}
