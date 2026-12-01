#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

if ! command -v node >/dev/null 2>&1; then
  echo "[ERRO] Node.js não encontrado. Instale o Node.js 20+ (ex.: via nvm ou gerenciador de pacotes) e tente novamente."
  exit 1
fi

if ! command -v npm >/dev/null 2>&1; then
  echo "[ERRO] npm não encontrado. Instale o npm junto com o Node.js 20+."
  exit 1
fi

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp ".env.example" ".env"
fi

if [ ! -d "node_modules" ]; then
  echo "Primeira execução detectada: instalando dependências..."
  npm install
  echo "Baixando navegador Chromium do Playwright..."
  npx playwright install chromium
  echo "Dica Linux: se o navegador falhar por falta de bibliotecas do sistema, rode:"
  echo "  npx playwright install-deps chromium"
fi

echo "Iniciando Painel Visual QA & Segurança..."
npm run ui -- --open
