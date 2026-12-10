import {
  Controller,
  Get,
  Post,
  Put,
  Delete,
  Body,
  Param,
  Req,
  Inject,
  UnauthorizedException,
  ConflictException,
  ForbiddenException,
  NotFoundException,
  BadRequestException,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { Request } from 'express';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
import { Store, rows, tokenHash, type Database } from './store';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  mfaConfigured,
  verifyTotpCode,
} from './mfa';
import { ready, verifyValue, canonical, validateAccountProfile } from '@dovo/core/crypto';
import {
  id,
  registrationSchema,
  challengeSchema,
  itemSaveSchema,
  recordSchema,
  cipherSchema,
  shareLinkCreateSchema,
  deviceRegistrationSchema,
  blobSchema,
  createVaultSchema,
  shareSchema,
  rotateSchema,
  encryptedAgentSchema,
  grantSchema,
  publicIdentitySchema,
  vaultSnapshotSchema,
  credentialChangeSchema,
  sessionMetadataSchema,
  type Profile,
  type Role,
} from '@dovo/core/schemas';

const authBody = z
  .object({
    challengeId: id,
    signature: z.string().max(100),
    metadata: sessionMetadataSchema.optional(),
    deviceId: id.optional(),
    deviceSignature: z.string().max(100).optional(),
  })
  .strict();
const mfaVerifyBody = z
  .object({
    mfaChallengeId: id,
    mfaToken: z.string().min(32).max(200),
    code: z.string().min(1).max(64),
    metadata: sessionMetadataSchema.optional(),
  })
  .strict();
const mfaProofBody = z
  .object({
    challengeId: id,
    signature: z.string().max(100),
    code: z.string().min(1).max(64),
  })
  .strict();
const pub = (profile: Profile) =>
  publicIdentitySchema.parse({
    id: profile.id,
    email: profile.email,
    boxKey: profile.boxKey,
    signKey: profile.signKey,
  });
@Controller()
export class ApiController {
  constructor(@Inject(Store) private readonly store: Store) {}
  private async user(request: Request): Promise<string> {
    const token = request.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]+)$/)?.[1];
    if (!token) throw new UnauthorizedException('Sign in to continue.');
    const row = (
      await rows<{ account_id: string }>(
        this.store.pool,
        'UPDATE sessions SET last_used_at=now() WHERE token_hash=$1 AND expires_at>now() RETURNING account_id',
        [tokenHash(token)],
      )
    )[0];
    if (!row) throw new UnauthorizedException('Your session has expired. Sign in again.');
    return row.account_id;
  }
  private async lockVault(db: Database, vaultId: string): Promise<void> {
    await db.query('SELECT id FROM vaults WHERE id=$1 FOR UPDATE', [vaultId]);
  }
  private async consumeChallenge(
    db: Database,
    challengeId: string,
    signature: string,
    purpose: 'auth' | 'mfa',
    signatureMode: 'account' | 'none' = 'account',
  ): Promise<{ profile: Profile; challenge: z.infer<typeof challengeSchema> } | null> {
    const pending = (
      await rows<{ value: unknown }>(
        db,
        'SELECT value FROM challenges WHERE id=$1 AND expires_at>now()',
        [challengeId],
      )
    )[0];
    if (!pending) throw new UnauthorizedException('Challenge expired or already used.');
    const initial = challengeSchema.parse(pending.value);
    if ((initial.purpose ?? 'auth') !== purpose)
      throw new UnauthorizedException('Challenge expired or already used.');
    await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [initial.accountId]);
    const row = (
      await rows<{ value: unknown }>(
        db,
        'DELETE FROM challenges WHERE id=$1 AND expires_at>now() RETURNING value',
        [challengeId],
      )
    )[0];
    if (!row) throw new UnauthorizedException('Challenge expired or already used.');
    const challenge = challengeSchema.parse(row.value),
      profile = await this.store.account(challenge.accountId, db);
    if (
      purpose === 'auth' &&
      signatureMode === 'account' &&
      !verifyValue('authentication', challenge, signature, profile.signKey)
    )
      return null;
    return { profile, challenge };
  }
  private async issueSession(
    db: Database,
    profile: Profile,
    metadata: z.infer<typeof sessionMetadataSchema> | undefined,
    deviceId?: string,
  ): Promise<{ token: string; expiresAt: string; sessionId: string }> {
    const token = randomBytes(32).toString('base64url'),
      sessionId = metadata?.id ?? randomUUID(),
      expiresAt = new Date(Date.now() + 8 * 60 * 60_000).toISOString();
    await db.query('DELETE FROM sessions WHERE expires_at<now()');
    await db.query(
      'INSERT INTO sessions(token_hash,account_id,expires_at,id,created_at,last_used_at,metadata,device_id)VALUES($1,$2,$3,$4,now(),now(),$5,$6)',
      [tokenHash(token), profile.id, expiresAt, sessionId, metadata ?? null, deviceId ?? null],
    );
    await this.store.audit(db, profile.id, null, 'account.sign_in');
    return { token, expiresAt, sessionId };
  }
  private metadataValid(
    profile: Profile,
    metadata: z.infer<typeof sessionMetadataSchema> | undefined,
  ): boolean {
    if (!metadata) return true;
    const { signature, ...value } = metadata;
    return (
      value.accountId === profile.id &&
      verifyValue('session-metadata', value, signature, profile.signKey)
    );
  }
  private async verifyMfaCode(db: Database, accountId: string, code: string): Promise<boolean> {
    const hash = hashRecoveryCode(code),
      recovered = await rows(
        db,
        'UPDATE mfa_recovery_codes SET used_at=now() WHERE account_id=$1 AND code_hash=$2 AND used_at IS NULL RETURNING code_hash',
        [accountId, hash],
      );
    if (recovered.length) return true;
    const row = (
      await rows<{ secret_cipher: string | null }>(
        db,
        'SELECT secret_cipher FROM mfa_totp WHERE account_id=$1',
        [accountId],
      )
    )[0];
    if (!row?.secret_cipher || !mfaConfigured()) return false;
    try {
      return verifyTotpCode(decryptTotpSecret(row.secret_cipher), code);
    } catch {
      return false;
    }
  }
  private requireMfa(): void {
    if (!mfaConfigured())
      throw new ServiceUnavailableException(
        'Two-factor authentication is not configured on this server.',
      );
  }
  @Get('health') health() {
    return { ok: true, service: 'dovo-pass', version: 1 };
  }
  @Post('accounts') async register(@Body() body: unknown) {
    const p = registrationSchema.parse(body);
    if (
      p.email !== p.email.trim().toLowerCase() ||
      p.identity.data.length > 4000 ||
      (p.recovery && p.recovery.identity.data.length > 4000)
    )
      throw new BadRequestException('Invalid account profile.');
    await ready;
    if ((p.credentialRevision ?? 1) !== 1)
      throw new BadRequestException('Invalid initial credential revision.');
    try {
      validateAccountProfile(p);
    } catch {
      throw new BadRequestException('Invalid account credential signature.');
    }
    try {
      await this.store.pool.query('INSERT INTO accounts(id,email,profile) VALUES($1,$2,$3)', [
        p.id,
        p.email,
        p,
      ]);
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === '23505')
        throw new ConflictException('This account already exists.');
      throw error;
    }
    return { id: p.id };
  }
  @Get('accounts/:email') async profile(@Param('email') email: string) {
    const row = (
      await rows<{ profile: unknown }>(
        this.store.pool,
        'SELECT profile FROM accounts WHERE email=$1',
        [z.email().parse(email).toLowerCase()],
      )
    )[0];
    if (!row) throw new NotFoundException('Account not found.');
    return registrationSchema.parse(row.profile);
  }
  @Post('auth/challenge') async challenge(@Body() body: unknown) {
    const { accountId } = z.object({ accountId: id }).strict().parse(body);
    await this.store.account(accountId);
    const value = {
      id: randomUUID(),
      accountId,
      nonce: randomBytes(32).toString('base64url'),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    };
    await this.store.transaction(async (db) => {
      await db.query('DELETE FROM challenges WHERE expires_at<now()');
      await db.query('INSERT INTO challenges(id,account_id,value,expires_at) VALUES($1,$2,$3,$4)', [
        value.id,
        accountId,
        value,
        value.expiresAt,
      ]);
    });
    return value;
  }
  @Post('auth/verify') async verify(@Body() body: unknown) {
    const input = authBody.parse(body);
    await ready;
    const result = await this.store.transaction(async (db) => {
      const consumed = await this.consumeChallenge(db, input.challengeId, input.signature, 'auth');
      if (!consumed) return null;
      const { profile, challenge } = consumed;
      if (!this.metadataValid(profile, input.metadata)) return null;
      let deviceId: string | undefined;
      if (input.deviceId || input.deviceSignature) {
        if (!input.deviceId || !input.deviceSignature) return null;
        const device = (
          await rows<{ public_key: string; revoked_at: Date | null }>(
            db,
            'SELECT public_key,revoked_at FROM devices WHERE id=$1 AND account_id=$2',
            [input.deviceId, profile.id],
          )
        )[0];
        if (
          !device ||
          device.revoked_at ||
          !verifyValue('device-authentication', challenge, input.deviceSignature, device.public_key)
        )
          return null;
        await db.query('UPDATE devices SET last_seen_at=now() WHERE id=$1', [input.deviceId]);
        deviceId = input.deviceId;
      }
      const mfa = (
        await rows<{ secret_cipher: string | null }>(
          db,
          'SELECT secret_cipher FROM mfa_totp WHERE account_id=$1',
          [profile.id],
        )
      )[0];
      if (mfa?.secret_cipher) {
        const mfaToken = randomBytes(32).toString('base64url'),
          mfaChallengeId = randomUUID(),
          value = {
            id: mfaChallengeId,
            accountId: profile.id,
            nonce: randomBytes(32).toString('base64url'),
            expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
            purpose: 'mfa' as const,
            secretHash: tokenHash(mfaToken),
            ...(deviceId ? { deviceId } : {}),
          };
        await db.query(
          'INSERT INTO challenges(id,account_id,value,expires_at) VALUES($1,$2,$3,$4)',
          [value.id, value.accountId, value, value.expiresAt],
        );
        return { mfaRequired: true as const, mfaChallengeId, mfaToken };
      }
      return this.issueSession(db, profile, input.metadata, deviceId);
    });
    if (!result)
      throw new UnauthorizedException('Invalid authentication proof or session metadata.');
    return result;
  }
  @Post('auth/device-status') async deviceStatus(@Body() body: unknown) {
    const input = z
      .object({
        challengeId: id,
        deviceId: id,
        signature: z.string().max(100),
      })
      .strict()
      .parse(body);
    await ready;
    return this.store.transaction(async (db) => {
      const consumed = await this.consumeChallenge(db, input.challengeId, '', 'auth', 'none');
      if (!consumed) throw new UnauthorizedException('Invalid device proof.');
      const { profile, challenge } = consumed,
        device = (
          await rows<{ public_key: string; revoked_at: Date | null }>(
            db,
            'SELECT public_key,revoked_at FROM devices WHERE id=$1 AND account_id=$2',
            [input.deviceId, profile.id],
          )
        )[0];
      if (!device) return { registered: false, revoked: false };
      if (device.revoked_at) return { registered: false, revoked: true };
      if (!verifyValue('device-status', challenge, input.signature, device.public_key))
        throw new UnauthorizedException('Invalid device proof.');
      await db.query('UPDATE devices SET last_seen_at=now() WHERE id=$1', [input.deviceId]);
      return { registered: true, revoked: false };
    });
  }
  @Post('auth/mfa/verify') async verifyMfa(@Body() body: unknown) {
    const input = mfaVerifyBody.parse(body);
    await ready;
    const result = await this.store.transaction(async (db) => {
      const consumed = await this.consumeChallenge(db, input.mfaChallengeId, '', 'mfa');
      if (!consumed) throw new UnauthorizedException('Invalid authenticator challenge.');
      const { profile, challenge } = consumed,
        expected = challenge.secretHash
          ? Buffer.from(challenge.secretHash, 'hex')
          : Buffer.alloc(0),
        actual = Buffer.from(tokenHash(input.mfaToken), 'hex');
      if (
        !challenge.secretHash ||
        expected.length !== actual.length ||
        !timingSafeEqual(expected, actual)
      )
        throw new UnauthorizedException('Invalid authenticator challenge.');
      if (!(await this.verifyMfaCode(db, profile.id, input.code)))
        throw new UnauthorizedException('Invalid authenticator code.');
      if (!this.metadataValid(profile, input.metadata)) return null;
      return this.issueSession(db, profile, input.metadata, challenge.deviceId);
    });
    if (!result)
      throw new UnauthorizedException('Invalid authentication proof or session metadata.');
    return result;
  }
  @Get('account/mfa/status') async mfaStatus(@Req() request: Request) {
    const user = await this.user(request);
    if (!mfaConfigured())
      return { configured: false, enabled: false, pending: false, recoveryCodesRemaining: 0 };
    const row = (
      await rows<{ secret_cipher: string | null; pending_cipher: string | null }>(
        this.store.pool,
        'SELECT secret_cipher,pending_cipher FROM mfa_totp WHERE account_id=$1',
        [user],
      )
    )[0];
    const remaining = (
      await rows<{ count: number }>(
        this.store.pool,
        'SELECT count(*)::int AS count FROM mfa_recovery_codes WHERE account_id=$1 AND used_at IS NULL',
        [user],
      )
    )[0]!.count;
    return {
      configured: true,
      enabled: Boolean(row?.secret_cipher),
      pending: Boolean(row?.pending_cipher),
      recoveryCodesRemaining: remaining,
    };
  }
  @Post('account/mfa/totp/start') async startTotp(@Req() request: Request) {
    const user = await this.user(request);
    this.requireMfa();
    const [profile, secret] = [await this.store.account(user), generateTotpSecret()];
    await this.store.pool.query(
      `INSERT INTO mfa_totp(account_id,pending_cipher) VALUES($1,$2)
       ON CONFLICT(account_id) DO UPDATE SET pending_cipher=EXCLUDED.pending_cipher`,
      [user, encryptTotpSecret(secret)],
    );
    const label = encodeURIComponent(`Dovo Pass:${profile.email}`);
    return {
      secret,
      otpauthUri: `otpauth://totp/${label}?secret=${secret}&issuer=Dovo%20Pass`,
    };
  }
  @Post('account/mfa/totp/confirm') async confirmTotp(
    @Req() request: Request,
    @Body() body: unknown,
  ) {
    const user = await this.user(request);
    this.requireMfa();
    const { code } = z
      .object({ code: z.string().min(1).max(64) })
      .strict()
      .parse(body);
    return this.store.transaction(async (db) => {
      await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [user]);
      const row = (
        await rows<{ pending_cipher: string | null }>(
          db,
          'SELECT pending_cipher FROM mfa_totp WHERE account_id=$1 FOR UPDATE',
          [user],
        )
      )[0];
      if (!row?.pending_cipher)
        throw new BadRequestException('No pending authenticator setup. Start setup again.');
      let secret: string;
      try {
        secret = decryptTotpSecret(row.pending_cipher);
      } catch {
        throw new BadRequestException('Authenticator setup has expired. Start setup again.');
      }
      if (!verifyTotpCode(secret, code))
        throw new UnauthorizedException('That authenticator code is not correct.');
      const codes = generateRecoveryCodes();
      await db.query('DELETE FROM mfa_recovery_codes WHERE account_id=$1', [user]);
      for (const recoveryCode of codes)
        await db.query('INSERT INTO mfa_recovery_codes(account_id,code_hash)VALUES($1,$2)', [
          user,
          hashRecoveryCode(recoveryCode),
        ]);
      await db.query(
        'UPDATE mfa_totp SET secret_cipher=pending_cipher,pending_cipher=NULL WHERE account_id=$1',
        [user],
      );
      await this.store.audit(db, user, null, 'account.mfa_enabled');
      return { recoveryCodes: codes };
    });
  }
  @Post('account/mfa/recovery-codes') async regenerateRecoveryCodes(
    @Req() request: Request,
    @Body() body: unknown,
  ) {
    const user = await this.user(request);
    this.requireMfa();
    const input = mfaProofBody.parse(body);
    await ready;
    return this.store.transaction(async (db) => {
      const consumed = await this.consumeChallenge(db, input.challengeId, input.signature, 'auth');
      if (!consumed || consumed.profile.id !== user)
        throw new UnauthorizedException('Invalid authentication proof.');
      if (!(await this.verifyMfaCode(db, user, input.code)))
        throw new UnauthorizedException('Invalid authenticator code.');
      const codes = generateRecoveryCodes();
      await db.query('DELETE FROM mfa_recovery_codes WHERE account_id=$1', [user]);
      for (const recoveryCode of codes)
        await db.query('INSERT INTO mfa_recovery_codes(account_id,code_hash)VALUES($1,$2)', [
          user,
          hashRecoveryCode(recoveryCode),
        ]);
      await this.store.audit(db, user, null, 'account.mfa_recovery_codes_regenerated');
      return { recoveryCodes: codes };
    });
  }
  @Post('account/mfa/totp/disable') async disableTotp(
    @Req() request: Request,
    @Body() body: unknown,
  ) {
    const user = await this.user(request);
    this.requireMfa();
    const input = mfaProofBody.parse(body);
    await ready;
    await this.store.transaction(async (db) => {
      const consumed = await this.consumeChallenge(db, input.challengeId, input.signature, 'auth');
      if (!consumed || consumed.profile.id !== user)
        throw new UnauthorizedException('Invalid authentication proof.');
      if (!(await this.verifyMfaCode(db, user, input.code)))
        throw new UnauthorizedException('Invalid authenticator code.');
      await db.query('DELETE FROM mfa_totp WHERE account_id=$1', [user]);
      await db.query('DELETE FROM mfa_recovery_codes WHERE account_id=$1', [user]);
      await this.store.audit(db, user, null, 'account.mfa_disabled');
    });
    return { ok: true };
  }
  @Post('account/devices') async registerDevice(@Req() request: Request, @Body() body: unknown) {
    const user = await this.user(request),
      input = deviceRegistrationSchema.parse(body);
    if (input.accountId !== user)
      throw new BadRequestException('Device registration belongs to another account.');
    const profile = await this.store.account(user),
      { signature, ...value } = input;
    if (!verifyValue('device-metadata', value, signature, profile.signKey))
      throw new BadRequestException('Invalid device registration signature.');
    await ready;
    try {
      await this.store.pool.query(
        'INSERT INTO devices(id,account_id,public_key,metadata)VALUES($1,$2,$3,$4)',
        [input.id, user, input.publicKey, input],
      );
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === '23505') {
        const existing = await rows<{ account_id: string; public_key: string }>(
          this.store.pool,
          'SELECT account_id,public_key FROM devices WHERE id=$1',
          [input.id],
        );
        if (existing[0]?.account_id === user && existing[0]?.public_key === input.publicKey)
          return { id: input.id };
        throw new ConflictException('This device identity is already registered.');
      }
      throw error;
    }
    await this.store.audit(this.store.pool, user, null, 'device.register', input.id);
    return { id: input.id };
  }
  @Get('account/devices') async devices(@Req() request: Request) {
    const user = await this.user(request);
    const result = await rows<{
      metadata: unknown;
      created_at: Date;
      revoked_at: Date | null;
    }>(
      this.store.pool,
      'SELECT metadata,created_at,revoked_at FROM devices WHERE account_id=$1 ORDER BY created_at DESC LIMIT 100',
      [user],
    );
    return {
      devices: result.map((row) => ({
        ...deviceRegistrationSchema.parse(row.metadata),
        createdAt: new Date(row.created_at).toISOString(),
        revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
      })),
    };
  }
  @Delete('account/devices/:deviceId') async revokeDevice(
    @Req() request: Request,
    @Param('deviceId') deviceParam: string,
  ) {
    const user = await this.user(request),
      deviceId = id.parse(deviceParam);
    await this.store.transaction(async (db) => {
      const updated = await db.query(
        'UPDATE devices SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND account_id=$2 RETURNING id',
        [deviceId, user],
      );
      if (!updated.rowCount) throw new NotFoundException('Device not found.');
      await db.query('DELETE FROM sessions WHERE account_id=$1 AND device_id=$2', [user, deviceId]);
      await this.store.audit(db, user, null, 'device.revoke', deviceId);
    });
    return { ok: true };
  }
  @Post('auth/logout') async logout(@Req() request: Request) {
    await this.user(request);
    const token = request.headers.authorization!.slice(7);
    await this.store.pool.query('DELETE FROM sessions WHERE token_hash=$1', [tokenHash(token)]);
    return { ok: true };
  }
  @Get('account/profile') async ownProfile(@Req() request: Request) {
    return this.store.account(await this.user(request));
  }
  @Put('account/credentials') async changeCredentials(
    @Req() request: Request,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      input = credentialChangeSchema.parse(body),
      next = input.profile;
    if (
      next.id !== user ||
      next.identity.data.length > 4000 ||
      next.credentialRevision !== input.expectedRevision + 1
    )
      throw new BadRequestException('Invalid credential change.');
    const hash = tokenHash(request.headers.authorization!.slice(7));
    return this.store.transaction(async (db) => {
      await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [user]);
      const current = await this.store.account(user, db);
      const session = await rows(
        db,
        'SELECT id FROM sessions WHERE token_hash=$1 AND account_id=$2 AND expires_at>now()',
        [hash, user],
      );
      if (!session.length)
        throw new UnauthorizedException(
          'Your session ended. Unlock again before changing credentials.',
        );
      if (canonical(pub(next)) !== canonical(pub(current)))
        throw new BadRequestException('Credential changes must preserve the account identity.');
      try {
        validateAccountProfile(next);
      } catch {
        throw new BadRequestException('Invalid account credential signature.');
      }
      if (canonical(current) === canonical(next)) return current;
      if ((current.credentialRevision ?? 1) !== input.expectedRevision)
        throw new ConflictException(
          'Account credentials changed elsewhere. Unlock with the current credentials and prepare a new change.',
        );
      await db.query('UPDATE accounts SET profile=$2 WHERE id=$1', [user, next]);
      await db.query('DELETE FROM sessions WHERE account_id=$1 AND token_hash<>$2', [user, hash]);
      await db.query('DELETE FROM challenges WHERE account_id=$1', [user]);
      await this.store.audit(db, user, null, 'account.credentials_changed');
      return next;
    });
  }
  @Put('account/recovery') async recoverCredentials(@Body() body: unknown) {
    const input = credentialChangeSchema.parse(body),
      next = input.profile;
    if (
      next.identity.data.length > 4000 ||
      (next.recovery && next.recovery.identity.data.length > 4000) ||
      next.credentialRevision !== input.expectedRevision + 1
    )
      throw new BadRequestException('Invalid account recovery.');
    return this.store.transaction(async (db) => {
      const locked = await rows(db, 'SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [next.id]);
      if (!locked.length) throw new NotFoundException('Account not found.');
      const current = await this.store.account(next.id, db);
      if (canonical(pub(next)) !== canonical(pub(current)))
        throw new BadRequestException('Recovery must preserve the account identity.');
      try {
        validateAccountProfile(next);
      } catch {
        throw new BadRequestException('Invalid account credential signature.');
      }
      if (canonical(current) === canonical(next)) return current;
      if ((current.credentialRevision ?? 1) !== input.expectedRevision)
        throw new ConflictException(
          'Account credentials changed elsewhere. Fetch the current profile and prepare a new recovery.',
        );
      await db.query('UPDATE accounts SET profile=$2 WHERE id=$1', [next.id, next]);
      await db.query('DELETE FROM sessions WHERE account_id=$1', [next.id]);
      await db.query('DELETE FROM challenges WHERE account_id=$1', [next.id]);
      await this.store.audit(db, next.id, null, 'account.recovered');
      return next;
    });
  }
  @Get('account/sessions') async sessions(@Req() request: Request) {
    const user = await this.user(request),
      hash = tokenHash(request.headers.authorization!.slice(7));
    return this.store.transaction(async (db) => {
      await db.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      const sessions = await rows(
        db,
        `SELECT id,created_at AS "createdAt",last_used_at AS "lastUsedAt",expires_at AS "expiresAt",token_hash=$2 AS current,metadata FROM sessions WHERE account_id=$1 AND expires_at>now() ORDER BY created_at DESC NULLS LAST,id LIMIT 200`,
        [user, hash],
      );
      const total = (
        await rows<{ total: number }>(
          db,
          'SELECT count(*)::int AS total FROM sessions WHERE account_id=$1 AND expires_at>now()',
          [user],
        )
      )[0]!.total;
      return { sessions, total };
    });
  }
  @Put('account/sessions/:sessionId') async renameSession(
    @Req() request: Request,
    @Param('sessionId') value: string,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      sessionId = id.parse(value),
      metadata = sessionMetadataSchema.parse(body),
      profile = await this.store.account(user);
    const { signature, ...contents } = metadata;
    if (
      contents.id !== sessionId ||
      contents.accountId !== user ||
      !verifyValue('session-metadata', contents, signature, profile.signKey)
    )
      throw new BadRequestException('Invalid session metadata.');
    await this.store.transaction(async (db) => {
      const changed = await rows(
        db,
        'UPDATE sessions SET metadata=$3 WHERE account_id=$1 AND id=$2 AND expires_at>now() RETURNING id',
        [user, sessionId, metadata],
      );
      if (!changed.length) throw new NotFoundException('Session not found.');
      await this.store.audit(db, user, null, 'account.session_renamed', sessionId);
    });
    return { ok: true };
  }
  @Delete('account/sessions/:sessionId') async revokeSession(
    @Req() request: Request,
    @Param('sessionId') value: string,
  ) {
    const user = await this.user(request),
      sessionId = id.parse(value),
      hash = tokenHash(request.headers.authorization!.slice(7));
    await this.store.transaction(async (db) => {
      const own = await rows(
        db,
        'SELECT id FROM sessions WHERE account_id=$1 AND id=$2 AND token_hash=$3',
        [user, sessionId, hash],
      );
      if (own.length) throw new BadRequestException('Use Sign out to end your current session.');
      const removed = await rows(
        db,
        'DELETE FROM sessions WHERE account_id=$1 AND id=$2 RETURNING id',
        [user, sessionId],
      );
      if (!removed.length) throw new NotFoundException('Session not found.');
      await this.store.audit(db, user, null, 'account.session_revoked', sessionId);
    });
    return { ok: true };
  }
  @Post('account/sessions/revoke-others') async revokeOthers(@Req() request: Request) {
    const user = await this.user(request),
      hash = tokenHash(request.headers.authorization!.slice(7));
    return this.store.transaction(async (db) => {
      await db.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE', [user]);
      const current = await rows(
        db,
        'SELECT id FROM sessions WHERE account_id=$1 AND token_hash=$2 AND expires_at>now()',
        [user, hash],
      );
      if (!current.length) throw new UnauthorizedException('Your session ended. Unlock again.');
      const removed = await rows(
        db,
        'DELETE FROM sessions WHERE account_id=$1 AND token_hash<>$2 RETURNING id',
        [user, hash],
      );
      await this.store.audit(db, user, null, 'account.other_sessions_revoked');
      return { revoked: removed.length };
    });
  }
  @Get('directory/:email') async directory(@Req() request: Request, @Param('email') email: string) {
    await this.user(request);
    return pub(await this.profile(email));
  }
  @Get('vaults') async vaults(@Req() request: Request) {
    const user = await this.user(request);
    return this.store.transaction(async (db) => {
      await db.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      const vaults = await rows<{
        id: string;
        epoch: number;
        metadata: unknown;
        envelope: unknown;
      }>(
        db,
        'SELECT v.id,v.epoch,v.metadata,m.envelope FROM vaults v JOIN members m ON m.vault_id=v.id WHERE m.account_id=$1 ORDER BY v.created_at',
        [user],
      );
      const result = [];
      for (const vault of vaults) {
        const members = await rows<{ profile: Profile; role: Role }>(
          db,
          'SELECT a.profile,m.role FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.vault_id=$1 ORDER BY a.email',
          [vault.id],
        );
        const records = await rows<{ value: unknown }>(
          db,
          'SELECT value FROM records WHERE vault_id=$1 ORDER BY id',
          [vault.id],
        );
        result.push(
          vaultSnapshotSchema.parse({
            ...vault,
            members: members.map((m) => ({ user: pub(m.profile), role: m.role })),
            records: records.map((r) => r.value),
          }),
        );
      }
      return result;
    });
  }
  @Post('vaults') async createVault(@Req() request: Request, @Body() body: unknown) {
    const user = await this.user(request),
      input = createVaultSchema.parse(body),
      profile = await this.store.account(user);
    const { signature, ...envelope } = input.envelope;
    if (
      envelope.vaultId !== input.id ||
      envelope.epoch !== 1 ||
      envelope.senderId !== user ||
      envelope.recipientId !== user ||
      !verifyValue('vault-key', envelope, signature, profile.signKey)
    )
      throw new BadRequestException('Invalid vault key envelope.');
    await this.store.transaction(async (db) => {
      await db.query('INSERT INTO vaults(id,metadata)VALUES($1,$2)', [input.id, input.metadata]);
      await db.query('INSERT INTO members(vault_id,account_id,role,envelope)VALUES($1,$2,$3,$4)', [
        input.id,
        user,
        'owner',
        input.envelope,
      ]);
      await this.store.audit(db, user, input.id, 'vault.create');
    });
    return { id: input.id };
  }
  @Put('vaults/:vaultId/items/:itemId') async save(
    @Req() request: Request,
    @Param('vaultId') vaultParam: string,
    @Param('itemId') itemParam: string,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(vaultParam),
      itemId = id.parse(itemParam),
      input = itemSaveSchema.parse(body),
      r = input.record;
    if (r.id !== itemId || r.vaultId !== vaultId || r.authorId !== user)
      throw new BadRequestException('Invalid item identity.');
    const { signature, ...value } = r,
      profile = await this.store.account(user);
    if (!verifyValue('record', value, signature, profile.signKey))
      throw new BadRequestException('Invalid item signature.');
    if (
      input.blobs.some((b) => b.itemId !== itemId || !input.attachmentIds.includes(b.id)) ||
      new Set(input.attachmentIds).size !== input.attachmentIds.length
    )
      throw new BadRequestException('Invalid attachments.');
    await this.store.transaction(async (db) => {
      await this.lockVault(db, vaultId);
      const member = await this.store.membership(vaultId, user, db, true);
      if (member.epoch !== r.epoch)
        throw new ConflictException('Vault keys changed. Sync before saving.');
      const old = (
        await rows<{ revision: number; vault_id: string; value: unknown }>(
          db,
          'SELECT revision,vault_id,value FROM records WHERE id=$1',
          [itemId],
        )
      )[0];
      if (
        old?.vault_id === vaultId &&
        old.revision === r.revision &&
        canonical(old.value) === canonical(r)
      )
        return;
      if ((old && old.vault_id !== vaultId) || r.revision !== (old ? old.revision + 1 : 1))
        throw new ConflictException(
          'This item changed elsewhere. Your draft has been preserved; sync before saving.',
        );
      if (old) {
        await db.query(
          'INSERT INTO record_history(record_id,revision,value)VALUES($1,$2,$3) ON CONFLICT(record_id,revision)DO NOTHING',
          [itemId, old.revision, old.value],
        );
        await db.query('UPDATE records SET revision=$2,value=$3 WHERE id=$1', [
          itemId,
          r.revision,
          r,
        ]);
        await db.query(
          `DELETE FROM record_history WHERE record_id=$1 AND revision NOT IN (
             SELECT revision FROM record_history WHERE record_id=$1 ORDER BY revision DESC LIMIT 50
           )`,
          [itemId],
        );
      } else
        await db.query('INSERT INTO records(id,vault_id,revision,value)VALUES($1,$2,$3,$4)', [
          itemId,
          vaultId,
          r.revision,
          r,
        ]);
      for (const blob of input.blobs) {
        if (blob.payload.data.length > 7_000_100)
          throw new BadRequestException('Attachment exceeds the 5 MiB limit.');
        await db.query('INSERT INTO blobs(id,item_id,value)VALUES($1,$2,$3)', [
          blob.id,
          itemId,
          blob,
        ]);
      }
      await db.query('DELETE FROM blobs WHERE item_id=$1 AND NOT(id=ANY($2::uuid[]))', [
        itemId,
        input.attachmentIds,
      ]);
      const count = (
        await rows<{ count: number }>(
          db,
          'SELECT count(*)::int AS count FROM blobs WHERE item_id=$1',
          [itemId],
        )
      )[0]!.count;
      if (count !== input.attachmentIds.length)
        throw new BadRequestException('An attachment is missing.');
      if (r.revokeGrants)
        await db.query('DELETE FROM grants WHERE item_id=$1 AND vault_id=$2', [itemId, vaultId]);
      await this.store.audit(db, user, vaultId, old ? 'item.update' : 'item.create', itemId);
    });
    return r;
  }
  @Post('share-links') async createShareLink(@Req() request: Request, @Body() body: unknown) {
    const user = await this.user(request),
      input = shareLinkCreateSchema.parse(body);
    if (input.ciphertext.data.length > 3_000_000)
      throw new BadRequestException('Shared item is too large.');
    if (input.expiresAt && Date.parse(input.expiresAt) <= Date.now())
      throw new BadRequestException('Secure link expiry must be in the future.');
    await this.store.transaction(async (db) => {
      await this.lockVault(db, input.vaultId);
      await this.store.membership(input.vaultId, user, db, true);
      const item = await rows(db, 'SELECT id FROM records WHERE id=$1 AND vault_id=$2', [
        input.itemId,
        input.vaultId,
      ]);
      if (!item.length) throw new NotFoundException('Item not found.');
      await db.query(
        'INSERT INTO share_links(id,vault_id,item_id,owner_id,ciphertext,expires_at,max_views)VALUES($1,$2,$3,$4,$5,$6,$7)',
        [
          input.id,
          input.vaultId,
          input.itemId,
          user,
          input.ciphertext,
          input.expiresAt ?? null,
          input.maxViews ?? null,
        ],
      );
      await this.store.audit(db, user, input.vaultId, 'share_link.create', input.itemId);
    });
    return { id: input.id };
  }
  @Get('share-links') async shareLinks(@Req() request: Request) {
    const user = await this.user(request);
    const result = await rows<{
      id: string;
      vault_id: string;
      item_id: string;
      views: number;
      max_views: number | null;
      expires_at: Date | null;
      revoked_at: Date | null;
      created_at: Date;
    }>(
      this.store.pool,
      'SELECT id,vault_id,item_id,views,max_views,expires_at,revoked_at,created_at FROM share_links WHERE owner_id=$1 ORDER BY created_at DESC LIMIT 100',
      [user],
    );
    return {
      links: result.map((row) => ({
        id: row.id,
        vaultId: row.vault_id,
        itemId: row.item_id,
        views: row.views,
        ...(row.max_views ? { maxViews: row.max_views } : {}),
        ...(row.expires_at ? { expiresAt: new Date(row.expires_at).toISOString() } : {}),
        revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
        createdAt: new Date(row.created_at).toISOString(),
      })),
    };
  }
  @Delete('share-links/:linkId') async revokeShareLink(
    @Req() request: Request,
    @Param('linkId') linkParam: string,
  ) {
    const user = await this.user(request),
      linkId = id.parse(linkParam);
    await this.store.transaction(async (db) => {
      const updated = await db.query(
        'UPDATE share_links SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1 AND owner_id=$2 RETURNING vault_id,item_id',
        [linkId, user],
      );
      if (!updated.rowCount) throw new NotFoundException('Secure link not found.');
      const row = updated.rows[0] as { vault_id: string; item_id: string };
      await this.store.audit(db, user, row.vault_id, 'share_link.revoke', row.item_id);
    });
    return { ok: true };
  }
  @Get('share-links/:linkId') async fetchShareLink(@Param('linkId') linkParam: string) {
    const linkId = id.parse(linkParam);
    return this.store.transaction(async (db) => {
      const row = (
        await rows<{
          ciphertext: unknown;
          expires_at: Date | null;
          max_views: number | null;
          views: number;
          revoked_at: Date | null;
        }>(
          db,
          'SELECT ciphertext,expires_at,max_views,views,revoked_at FROM share_links WHERE id=$1 FOR UPDATE',
          [linkId],
        )
      )[0];
      if (
        !row ||
        row.revoked_at ||
        (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) ||
        (row.max_views !== null && row.views >= row.max_views)
      )
        throw new NotFoundException('This link is no longer available.');
      await db.query('UPDATE share_links SET views=views+1 WHERE id=$1', [linkId]);
      return {
        ciphertext: cipherSchema.parse(row.ciphertext),
        ...(row.expires_at ? { expiresAt: new Date(row.expires_at).toISOString() } : {}),
        views: row.views + 1,
      };
    });
  }
  @Get('vaults/:vaultId/items/:itemId/history') async history(
    @Req() request: Request,
    @Param('vaultId') v: string,
    @Param('itemId') i: string,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(v),
      itemId = id.parse(i);
    await this.store.membership(vaultId, user);
    const exists = await rows(
      this.store.pool,
      'SELECT id FROM records WHERE id=$1 AND vault_id=$2',
      [itemId, vaultId],
    );
    if (!exists.length) throw new NotFoundException('Item not found.');
    const result = await rows<{ value: unknown; superseded_at: Date }>(
      this.store.pool,
      'SELECT value,superseded_at FROM record_history WHERE record_id=$1 ORDER BY revision DESC LIMIT 50',
      [itemId],
    );
    return {
      history: result.map((row) => ({
        record: recordSchema.parse(row.value),
        supersededAt: new Date(row.superseded_at).toISOString(),
      })),
    };
  }
  @Delete('vaults/:vaultId/items/:itemId/:revision') async removeItem(
    @Req() request: Request,
    @Param('vaultId') v: string,
    @Param('itemId') i: string,
    @Param('revision') rev: string,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(v),
      itemId = id.parse(i),
      revision = z.coerce.number().int().positive().parse(rev);
    await this.store.transaction(async (db) => {
      await this.lockVault(db, vaultId);
      await this.store.membership(vaultId, user, db, true);
      const deleted = await db.query(
        'DELETE FROM records WHERE id=$1 AND vault_id=$2 AND revision=$3',
        [itemId, vaultId, revision],
      );
      if (!deleted.rowCount)
        throw new ConflictException('Item changed or no longer exists. Sync before deleting.');
      await this.store.audit(db, user, vaultId, 'item.delete', itemId);
    });
    return { ok: true };
  }
  @Get('vaults/:vaultId/blobs/:blobId') async blob(
    @Req() request: Request,
    @Param('vaultId') v: string,
    @Param('blobId') b: string,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(v),
      blobId = id.parse(b);
    await this.store.membership(vaultId, user);
    const row = (
      await rows<{ value: unknown }>(
        this.store.pool,
        'SELECT b.value FROM blobs b JOIN records r ON r.id=b.item_id JOIN members m ON m.vault_id=r.vault_id WHERE b.id=$1 AND r.vault_id=$2 AND m.account_id=$3',
        [blobId, vaultId, user],
      )
    )[0];
    if (!row) throw new NotFoundException('Attachment not found.');
    return blobSchema.parse(row.value);
  }
  @Get('vaults/:vaultId/blobs') async blobs(@Req() request: Request, @Param('vaultId') v: string) {
    const user = await this.user(request),
      vaultId = id.parse(v);
    await this.store.membership(vaultId, user);
    const result = await rows<{ value: unknown }>(
      this.store.pool,
      'SELECT b.value FROM blobs b JOIN records r ON r.id=b.item_id JOIN members m ON m.vault_id=r.vault_id WHERE r.vault_id=$1 AND m.account_id=$2',
      [vaultId, user],
    );
    return result.map((r) => blobSchema.parse(r.value));
  }
  @Post('vaults/:vaultId/members') async share(
    @Req() request: Request,
    @Param('vaultId') v: string,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(v),
      input = shareSchema.parse(body),
      profile = await this.store.account(user);
    const { signature, ...value } = input.envelope;
    if (
      value.vaultId !== vaultId ||
      value.senderId !== user ||
      !verifyValue('vault-key', value, signature, profile.signKey)
    )
      throw new BadRequestException('Invalid sharing envelope.');
    await this.store.transaction(async (db) => {
      await this.lockVault(db, vaultId);
      const member = await this.store.membership(vaultId, user, db);
      if (member.role !== 'owner')
        throw new ForbiddenException('Only the owner can manage sharing.');
      if (value.recipientId === user || member.epoch !== value.epoch)
        throw new BadRequestException('Invalid sharing request.');
      await this.store.account(value.recipientId, db);
      const count = (
        await rows<{ count: number }>(
          db,
          'SELECT count(*)::int AS count FROM members WHERE vault_id=$1',
          [vaultId],
        )
      )[0]!.count;
      if (count >= 100) throw new BadRequestException('A vault supports at most 100 members.');
      await db.query(
        'INSERT INTO members(vault_id,account_id,role,envelope)VALUES($1,$2,$3,$4) ON CONFLICT(vault_id,account_id) DO UPDATE SET role=EXCLUDED.role,envelope=EXCLUDED.envelope',
        [vaultId, value.recipientId, input.role, input.envelope],
      );
      await this.store.audit(db, user, vaultId, 'member.share', value.recipientId);
    });
    return { ok: true };
  }
  @Post('vaults/:vaultId/remove/:memberId') async rotate(
    @Req() request: Request,
    @Param('vaultId') v: string,
    @Param('memberId') m: string,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      vaultId = id.parse(v),
      memberId = id.parse(m),
      input = rotateSchema.parse(body),
      profile = await this.store.account(user);
    if (memberId === user) throw new BadRequestException('The owner cannot remove themselves.');
    await this.store.transaction(async (db) => {
      await this.lockVault(db, vaultId);
      const membership = await this.store.membership(vaultId, user, db);
      if (membership.role !== 'owner')
        throw new ForbiddenException('Only the owner can remove members.');
      if (input.epoch !== membership.epoch + 1)
        throw new ConflictException('Vault changed. Sync and try again.');
      const members = await rows<{ account_id: string }>(
        db,
        'SELECT account_id FROM members WHERE vault_id=$1',
        [vaultId],
      );
      if (!members.some((m) => m.account_id === memberId))
        throw new NotFoundException('Member not found.');
      const remaining = members
        .map((m) => m.account_id)
        .filter((i) => i !== memberId)
        .sort();
      if (
        JSON.stringify(remaining) !==
        JSON.stringify(input.envelopes.map((e) => e.recipientId).sort())
      )
        throw new BadRequestException('Missing member keys.');
      for (const envelope of input.envelopes) {
        const { signature, ...value } = envelope;
        if (
          value.vaultId !== vaultId ||
          value.epoch !== input.epoch ||
          value.senderId !== user ||
          !verifyValue('vault-key', value, signature, profile.signKey)
        )
          throw new BadRequestException('Invalid rotated key.');
      }
      const current = await rows<{ id: string; revision: number }>(
        db,
        'SELECT id,revision FROM records WHERE vault_id=$1',
        [vaultId],
      );
      if (
        JSON.stringify(current.map((r) => r.id).sort()) !==
        JSON.stringify(input.records.map((r) => r.id).sort())
      )
        throw new ConflictException('Items changed during key rotation.');
      for (const r of input.records) {
        const { signature, ...value } = r;
        if (
          r.vaultId !== vaultId ||
          r.epoch !== input.epoch ||
          r.authorId !== user ||
          r.revision !== current.find((c) => c.id === r.id)!.revision + 1 ||
          !verifyValue('record', value, signature, profile.signKey)
        )
          throw new BadRequestException('Invalid rotated item.');
      }
      const blobs = await rows<{ id: string; item_id: string }>(
        db,
        'SELECT b.id,b.item_id FROM blobs b JOIN records r ON r.id=b.item_id WHERE r.vault_id=$1',
        [vaultId],
      );
      if (
        JSON.stringify(blobs.map((b) => b.id).sort()) !==
          JSON.stringify(input.blobs.map((b) => b.id).sort()) ||
        input.blobs.some((b) => blobs.find((old) => old.id === b.id)?.item_id !== b.itemId)
      )
        throw new BadRequestException('Missing rotated attachments.');
      await db.query('UPDATE vaults SET epoch=$2,metadata=$3 WHERE id=$1', [
        vaultId,
        input.epoch,
        input.metadata,
      ]);
      await db.query('DELETE FROM members WHERE vault_id=$1 AND account_id=$2', [
        vaultId,
        memberId,
      ]);
      for (const e of input.envelopes)
        await db.query('UPDATE members SET envelope=$3 WHERE vault_id=$1 AND account_id=$2', [
          vaultId,
          e.recipientId,
          e,
        ]);
      // History is encrypted to the old vault epoch; rotation makes it unreadable.
      await db.query(
        'DELETE FROM record_history WHERE record_id IN (SELECT id FROM records WHERE vault_id=$1)',
        [vaultId],
      );
      for (const r of input.records)
        await db.query('UPDATE records SET revision=$2,value=$3 WHERE id=$1', [
          r.id,
          r.revision,
          r,
        ]);
      for (const b of input.blobs)
        await db.query('UPDATE blobs SET value=$2 WHERE id=$1', [b.id, b]);
      await db.query('DELETE FROM grants WHERE vault_id=$1', [vaultId]);
      await this.store.audit(db, user, vaultId, 'member.remove_and_rekey', memberId);
    });
    return { ok: true };
  }
  @Get('agents') async agents(@Req() request: Request) {
    const user = await this.user(request);
    const agents = await rows<{
      id: string;
      name: string | null;
      boxKey: string;
      metadata: unknown;
    }>(
      this.store.pool,
      'SELECT id,name,box_key AS "boxKey",metadata FROM agents WHERE owner_id=$1',
      [user],
    );
    return agents.map(
      (agent) => agent.metadata ?? { id: agent.id, name: agent.name, boxKey: agent.boxKey },
    );
  }
  @Post('agents') async createAgent(@Req() request: Request, @Body() body: unknown) {
    const user = await this.user(request),
      input = encryptedAgentSchema.parse(body),
      token = randomBytes(32).toString('base64url');
    const profile = await this.store.account(user),
      { signature, ...value } = input;
    if (input.ownerId !== user || !verifyValue('agent-metadata', value, signature, profile.signKey))
      throw new BadRequestException('Invalid agent identity.');
    await this.store.pool.query(
      'INSERT INTO agents(id,owner_id,metadata,box_key,token_hash)VALUES($1,$2,$3,$4,$5)',
      [input.id, user, input, input.boxKey, tokenHash(token)],
    );
    return { agent: input, token };
  }
  @Put('agents/:agentId') async migrateAgent(
    @Req() request: Request,
    @Param('agentId') a: string,
    @Body() body: unknown,
  ) {
    const user = await this.user(request),
      agentId = id.parse(a),
      input = encryptedAgentSchema.parse(body),
      profile = await this.store.account(user),
      { signature, ...value } = input;
    if (
      input.id !== agentId ||
      input.ownerId !== user ||
      !verifyValue('agent-metadata', value, signature, profile.signKey)
    )
      throw new BadRequestException('Invalid agent identity.');
    const result = await this.store.pool.query(
      'UPDATE agents SET metadata=$4,name=NULL WHERE id=$1 AND owner_id=$2 AND box_key=$3',
      [agentId, user, input.boxKey, input],
    );
    if (!result.rowCount) throw new NotFoundException('Agent not found.');
    return { ok: true };
  }
  @Post('grants') async grant(@Req() request: Request, @Body() body: unknown) {
    const user = await this.user(request),
      input = grantSchema.parse(body),
      profile = await this.store.account(user),
      { signature, ...value } = input;
    if (input.issuerId !== user || !verifyValue('agent-grant', value, signature, profile.signKey))
      throw new BadRequestException('Invalid agent grant.');
    if (
      Date.parse(input.expiresAt) <= Date.now() ||
      Date.parse(input.expiresAt) > Date.now() + 24 * 60 * 60_000
    )
      throw new BadRequestException('Grant expiry must be within 24 hours.');
    await this.store.transaction(async (db) => {
      await this.lockVault(db, input.vaultId);
      await this.store.membership(input.vaultId, user, db, true);
      const agent = await rows(db, 'SELECT id FROM agents WHERE id=$1 AND owner_id=$2', [
        input.agentId,
        user,
      ]);
      const item = await rows<{ id: string; revision: number }>(
        db,
        'SELECT id,revision FROM records WHERE id=$1 AND vault_id=$2',
        [input.itemId, input.vaultId],
      );
      if (!agent.length || !item.length) throw new NotFoundException('Agent or item not found.');
      if (input.itemRevision !== item[0]!.revision)
        throw new ConflictException('This item changed. Sync before granting agent access.');
      await db.query(
        'INSERT INTO grants(id,agent_id,vault_id,item_id,issuer_id,expires_at,value)VALUES($1,$2,$3,$4,$5,$6,$7)',
        [input.id, input.agentId, input.vaultId, input.itemId, user, input.expiresAt, input],
      );
      await this.store.audit(db, user, input.vaultId, 'agent.grant', input.id);
    });
    return { id: input.id };
  }
  @Get('grants') async grants(@Req() request: Request) {
    const user = await this.user(request);
    return (
      await rows<{ value: unknown }>(
        this.store.pool,
        'SELECT value FROM grants WHERE issuer_id=$1 AND expires_at>now() ORDER BY expires_at',
        [user],
      )
    ).map((r) => grantSchema.parse(r.value));
  }
  @Delete('grants/:grantId') async revoke(@Req() request: Request, @Param('grantId') g: string) {
    const user = await this.user(request),
      grantId = id.parse(g);
    await this.store.transaction(async (db) => {
      const removed = await rows<{ vault_id: string }>(
        db,
        'DELETE FROM grants WHERE id=$1 AND issuer_id=$2 RETURNING vault_id',
        [grantId, user],
      );
      if (!removed.length) throw new NotFoundException('Grant not found.');
      await this.store.audit(db, user, removed[0]!.vault_id, 'agent.revoke', grantId);
    });
    return { ok: true };
  }
  @Get('agent/grants') async agentGrants(@Req() request: Request) {
    const token = request.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]+)$/)?.[1];
    if (!token) throw new UnauthorizedException();
    const agent = (
      await rows<{ id: string; owner_id: string }>(
        this.store.pool,
        'SELECT id,owner_id FROM agents WHERE token_hash=$1',
        [tokenHash(token)],
      )
    )[0];
    if (!agent) throw new UnauthorizedException();
    return this.store.transaction(async (db) => {
      const result = await rows<{ value: unknown }>(
        db,
        'SELECT g.value FROM grants g JOIN members m ON m.vault_id=g.vault_id AND m.account_id=g.issuer_id WHERE g.agent_id=$1 AND g.expires_at>now()',
        [agent.id],
      );
      await this.store.audit(db, agent.id, null, 'agent.fetch_grants');
      return result.map((r) => grantSchema.parse(r.value));
    });
  }
  @Get('audit') async audit(@Req() request: Request) {
    const user = await this.user(request);
    return rows(
      this.store.pool,
      'SELECT action,subject_id AS "subjectId",vault_id AS "vaultId",created_at AS "createdAt" FROM audit WHERE actor_id=$1 OR vault_id IN(SELECT vault_id FROM members WHERE account_id=$1 AND role=\'owner\') ORDER BY id DESC LIMIT 100',
      [user],
    );
  }
}
