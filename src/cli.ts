import path from 'node:path';
import { loadTargetConfig } from './core/config.js';
import { runSuite } from './core/orchestrator.js';
import type { BotName, CliOptions } from './types.js';

const VALID_BOTS: ReadonlySet<BotName> = new Set(['smoke', 'chaos', 'security', 'stress', 'zap']);

function printHelp(): void {
  console.log(`
Uso:
  npm run scan -- --config <caminho.yaml> [opções]

Opções:
  --config <path>     Caminho para o YAML do sistema em homologação (obrigatório)
  --bots <lista>      Bots separados por vírgula: smoke,chaos,security,stress,zap
  --headed            Abre o navegador visível durante os testes
  --out <dir>         Diretório base personalizado para os relatórios
  --fail-on-high      Retorna código de saída 2 se houver falhas CRITICAL ou HIGH
  --help              Exibe esta ajuda
`);
}

function parseCliArgs(argv: string[]): CliOptions {
  let configPath = '';
  let bots: BotName[] | undefined;
  let headless = true;
  let outDir: string | undefined;
  let failOnHigh = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      printHelp();
      process.exit(0);
    } else if (arg === '--config' && argv[i + 1]) {
      configPath = argv[++i];
    } else if (arg === '--bots' && argv[i + 1]) {
      const parts = argv[++i]
        .split(',')
        .map((s) => s.trim().toLowerCase() as BotName)
        .filter(Boolean);
      for (const p of parts) {
        if (!VALID_BOTS.has(p)) {
          throw new Error(`Bot inválido em --bots: "${p}". Valores válidos: smoke, chaos, security, stress, zap.`);
        }
      }
      bots = parts;
    } else if (arg === '--headed') {
      headless = false;
    } else if (arg === '--out' && argv[i + 1]) {
      outDir = argv[++i];
    } else if (arg === '--fail-on-high') {
      failOnHigh = true;
    }
  }

  if (!configPath) {
    printHelp();
    throw new Error('Parâmetro obrigatório --config <path> não informado.');
  }

  return { configPath, bots, headless, outDir, failOnHigh };
}

async function main(): Promise<void> {
  try {
    const options = parseCliArgs(process.argv.slice(2));
    const config = loadTargetConfig(options.configPath);

    console.log(`\n=== QA & Security Bot Suite ===`);
    console.log(`Sistema: ${config.systemName} (${config.systemId})`);
    console.log(`Alvo:    ${config.baseUrl}`);

    const { report, outputDir } = await runSuite(config, options);

    console.log('\n=== Resumo da Execução ===');
    console.log(`Status Geral: ${report.summary.overallStatus}`);
    console.log(
      `Achados: Total=${report.summary.total} | Críticas=${report.summary.bySeverity.CRITICAL} | Altas=${report.summary.bySeverity.HIGH} | Médias=${report.summary.bySeverity.MEDIUM} | Baixas=${report.summary.bySeverity.LOW} | Info=${report.summary.bySeverity.INFO}`,
    );
    console.log(
      `Regressão: Novas=${report.summary.newCount} | Persistentes=${report.summary.persistentCount} | Corrigidas=${report.summary.fixedCount}`,
    );
    console.log(`Relatório HTML: ${path.join(outputDir, 'report.html')}`);
    console.log(`Relatório MD:   ${path.join(outputDir, 'report.md')}`);
    console.log(`Relatório JSON: ${path.join(outputDir, 'report.json')}\n`);

    const shouldFail = options.failOnHigh || config.failOnHigh;
    if (
      shouldFail &&
      (report.summary.bySeverity.CRITICAL > 0 || report.summary.bySeverity.HIGH > 0)
    ) {
      process.exit(2);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`\n[ERRO] ${message}`);
    process.exit(1);
  }
}

void main();
