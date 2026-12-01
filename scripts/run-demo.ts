import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const DEMO_PORT = Number(process.env.DEMO_PORT || 4173);
const HEALTH_URL = `http://127.0.0.1:${DEMO_PORT}/api/status`;

function resolveTsxCliPath(): string {
  const tsxCliPath = path.resolve(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
  if (!fs.existsSync(tsxCliPath)) {
    throw new Error(`Não foi possível localizar o executável do tsx em: ${tsxCliPath}`);
  }
  return tsxCliPath;
}

async function waitForServer(url: string, timeoutMs = 15000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        return;
      }
    } catch {
      // Server not ready yet
    }
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  throw new Error(`Servidor demo não respondeu em ${url} dentro de ${timeoutMs} ms.`);
}

function stopChild(child: ChildProcess | null): void {
  if (!child || child.killed || child.exitCode !== null) {
    return;
  }
  try {
    child.kill('SIGTERM');
  } catch {
    // ignore
  }
}

async function main(): Promise<void> {
  const tsxCli = resolveTsxCliPath();
  const extraArgs = process.argv.slice(2);

  console.log(`Iniciando servidor demo em http://127.0.0.1:${DEMO_PORT}...`);
  const serverProc = spawn(process.execPath, [tsxCli, 'demo/server.ts'], {
    cwd: process.cwd(),
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, DEMO_PORT: String(DEMO_PORT) },
  });

  serverProc.stderr?.on('data', (chunk) => {
    process.stderr.write(`[demo-server] ${chunk}`);
  });

  const handleSignal = (signal: NodeJS.Signals) => {
    stopChild(serverProc);
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };
  process.once('SIGINT', handleSignal);
  process.once('SIGTERM', handleSignal);

  let exitCode = 1;

  try {
    await waitForServer(HEALTH_URL, 15000);
    console.log('Servidor demo pronto. Executando suíte de bots...\n');

    exitCode = await new Promise<number>((resolve, reject) => {
      const cliArgs = [tsxCli, 'src/cli.ts', '--config', 'configs/demo-local.yaml', ...extraArgs];
      const cliProc = spawn(process.execPath, cliArgs, {
        cwd: process.cwd(),
        stdio: 'inherit',
        env: process.env,
      });

      cliProc.on('error', reject);
      cliProc.on('close', (code) => resolve(code ?? 1));
    });
  } finally {
    process.off('SIGINT', handleSignal);
    process.off('SIGTERM', handleSignal);
    stopChild(serverProc);
  }

  process.exit(exitCode);
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`[ERRO] ${msg}`);
  process.exit(1);
});
