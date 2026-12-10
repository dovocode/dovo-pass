import { readFile, stat } from 'node:fs/promises';
import { z } from 'zod';
import {
  ready,
  agentConfigurationSchema,
  grantSchema,
  openGrant,
  serverUrl,
  type AgentConfiguration,
  type GrantContents,
  type Grant,
} from '@dovo/core';
export class AgentBroker {
  constructor(private readonly config: AgentConfiguration) {
    serverUrl(config.apiUrl);
  }
  static async fromFile(path: string): Promise<AgentBroker> {
    const info = await stat(path);
    if (process.platform !== 'win32' && (info.mode & 0o077) !== 0)
      throw new Error('Agent configuration must be private. Set its file permissions to 0600.');
    await ready;
    return new AgentBroker(
      agentConfigurationSchema.parse(JSON.parse(await readFile(path, 'utf8'))),
    );
  }
  async grants(): Promise<{ grant: Grant; contents: GrantContents }[]> {
    const response = await fetch(`${this.config.apiUrl}/agent/grants`, {
      headers: { Authorization: `Bearer ${this.config.token}` },
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`Agent authorization failed (${response.status}).`);
    return z
      .array(grantSchema)
      .parse(await response.json())
      .map((grant) => {
        if (grant.agentId !== this.config.id) throw new Error('Grant belongs to another agent.');
        return {
          grant,
          contents: openGrant(
            grant,
            this.config.boxKey,
            this.config.privateKey,
            this.config.issuer,
          ),
        };
      });
  }
  async credential(grantId: string, fieldId: string, operation: 'http' | 'environment') {
    const entry = (await this.grants()).find((g) => g.grant.id === grantId);
    if (!entry) throw new Error('Grant is expired, revoked, or unavailable.');
    if (!entry.contents.operations.includes(operation))
      throw new Error(`This grant does not permit ${operation} access.`);
    const field = entry.contents.item.fields.find((f) => f.id === fieldId);
    if (!field?.value) throw new Error('The selected credential field is empty or unavailable.');
    return { value: field.value, contents: entry.contents };
  }
  async request(input: {
    grantId: string;
    fieldId: string;
    url: string;
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: string;
  }) {
    const credential = await this.credential(input.grantId, input.fieldId, 'http'),
      url = new URL(input.url);
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      !credential.contents.allowedOrigins.includes(url.origin)
    )
      throw new Error('This destination is outside the grant.');
    if ((input.body?.length ?? 0) > 64 * 1024) throw new Error('Request body exceeds 64 KiB.');
    const response = await fetch(url, {
      method: input.method,
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${credential.value}`,
        ...(input.body ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(input.body ? { body: input.body } : {}),
      signal: AbortSignal.timeout(15_000),
    });
    const reader = response.body?.getReader();
    let text = '';
    const decoder = new TextDecoder();
    let size = 0;
    if (reader)
      try {
        for (;;) {
          const part = await reader.read();
          if (part.done) break;
          size += part.value.length;
          if (size > 1024 * 1024) throw new Error('Response exceeds 1 MiB.');
          text += decoder.decode(part.value, { stream: true });
        }
        text += decoder.decode();
      } finally {
        await reader.cancel();
      }
    return { status: response.status, body: text.replaceAll(credential.value, '[REDACTED]') };
  }
}
