#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { spawn } from 'node:child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { AgentBroker } from './broker';
async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      config: { type: 'string', short: 'c' },
      grant: { type: 'string' },
      field: { type: 'string', default: 'password' },
      env: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help || !values.config) {
    console.log(
      'Dovo Pass agent broker\n\n  dovo-pass mcp --config ./agent.json\n  dovo-pass run --config ./agent.json --grant <id> --field password --env API_TOKEN -- <command> [args]\n\nConfiguration files contain agent credentials. Keep them private (0600).',
    );
    return;
  }
  const broker = await AgentBroker.fromFile(values.config),
    [command, ...args] = positionals;
  if (command === 'run') {
    if (!values.grant || !values.env || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(values.env) || !args[0])
      throw new Error('Specify --grant, --env, and a command after --.');
    const credential = await broker.credential(values.grant, values.field, 'environment');
    const child = spawn(args[0], args.slice(1), {
      shell: false,
      stdio: 'inherit',
      env: { ...process.env, [values.env]: credential.value },
    });
    child.on('error', (error) => {
      console.error(error.message);
      process.exitCode = 1;
    });
    child.on('exit', (code, signal) => {
      process.exitCode = code ?? (signal ? 1 : 0);
    });
    return;
  }
  if (command !== 'mcp') throw new Error('Choose mcp or run. Use --help for usage.');
  const server = new McpServer({ name: 'dovo-pass', version: '0.1.0' });
  server.registerTool(
    'list_credentials',
    {
      description: 'List active delegated credentials and field names. Secret values are excluded.',
    },
    async () => ({
      content: [
        {
          type: 'text',
          text: JSON.stringify(
            (await broker.grants()).map(({ grant, contents }) => ({
              grantId: grant.id,
              title: contents.item.title,
              fields: contents.item.fields.map((f) => ({ id: f.id, label: f.label })),
              operations: contents.operations,
              allowedOrigins: contents.allowedOrigins,
              expiresAt: grant.expiresAt,
            })),
          ),
        },
      ],
    }),
  );
  server.registerTool(
    'http_request',
    {
      description:
        'Make a request to an explicitly allowed HTTPS origin using a delegated bearer credential. Redirects are blocked.',
      inputSchema: {
        grantId: z.uuid(),
        fieldId: z.string().default('password'),
        url: z.url(),
        method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).default('GET'),
        body: z
          .string()
          .max(64 * 1024)
          .optional(),
      },
    },
    async (input) => ({
      content: [{ type: 'text', text: JSON.stringify(await broker.request(input)) }],
    }),
  );
  await server.connect(new StdioServerTransport());
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'Agent broker failed.');
  process.exitCode = 1;
});
