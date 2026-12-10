import 'reflect-metadata';
import { Module, Catch, ArgumentsHost, ExceptionFilter, HttpException } from '@nestjs/common';
import { NestFactory, APP_GUARD } from '@nestjs/core';
import { ThrottlerModule, ThrottlerGuard } from '@nestjs/throttler';
import helmet from 'helmet';
import { json } from 'express';
import type { Response } from 'express';
import { ZodError } from 'zod';
import { Store } from './store';
import { ApiController } from './controller';
import { ready } from '@dovo/core/crypto';
@Catch()
class Errors implements ExceptionFilter {
  catch(error: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<Response>();
    if (error instanceof ZodError) {
      response.status(400).json({
        message: 'Invalid request.',
        issues: error.issues.map((i) => ({ path: i.path, message: i.message })),
      });
      return;
    }
    if (error instanceof HttpException) {
      response.status(error.getStatus()).json(error.getResponse());
      return;
    }
    console.error(error instanceof Error ? `${error.name}: ${error.message}` : 'Internal error');
    response.status(500).json({ message: 'The request could not be completed.' });
  }
}
@Module({
  imports: [ThrottlerModule.forRoot([{ ttl: 60_000, limit: 120 }])],
  controllers: [ApiController],
  providers: [Store, { provide: APP_GUARD, useClass: ThrottlerGuard }],
})
class AppModule {}
await ready;
const app = await NestFactory.create(AppModule, { bodyParser: false });
app.use(helmet());
app.use(json({ limit: '145mb' }));
app.enableCors({
  origin: (
    process.env.WEB_ORIGINS ??
    'http://localhost:5173,http://localhost:1420,tauri://localhost,http://tauri.localhost'
  ).split(','),
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
});
app.useGlobalFilters(new Errors());
app.enableShutdownHooks();
await app.listen(Number(process.env.PORT ?? 3001), '0.0.0.0');
