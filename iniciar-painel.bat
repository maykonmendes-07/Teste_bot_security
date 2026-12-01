@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo [ERRO] Node.js nao encontrado.
  echo Instale o Node.js 20 ou superior em https://nodejs.org/ e tente novamente.
  pause
  exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 (
  echo [ERRO] npm nao encontrado. Reinstale o Node.js e tente novamente.
  pause
  exit /b 1
)

if not exist ".env" (
  if exist ".env.example" (
    copy /Y ".env.example" ".env" >nul
  )
)

if not exist "node_modules" (
  echo Primeira execucao detectada: instalando dependencias...
  call npm install
  if errorlevel 1 (
    echo [ERRO] Falha ao instalar dependencias npm.
    pause
    exit /b 1
  )
  echo Baixando navegador Chromium do Playwright...
  call npx playwright install chromium
  if errorlevel 1 (
    echo [ERRO] Falha ao instalar Chromium do Playwright.
    pause
    exit /b 1
  )
)

echo Iniciando Painel Visual QA e Seguranca...
call npm run ui -- --open
if errorlevel 1 (
  echo [ERRO] O painel foi encerrado com erro.
  pause
  exit /b 1
)
