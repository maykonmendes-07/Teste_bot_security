# QA & Security Bot Suite (Homologação)

Suíte automatizada em **TypeScript + Playwright** para testar os sistemas da equipe em **homologação**.  
Ela executa em sequência **bots especialistas** — simulando desde a navegação básica até um usuário tentando quebrar formulários e fluxos, além de checagens defensivas de segurança — e gera um **relatório consolidado (HTML, Markdown e JSON)** com evidências, screenshots e comparativo de regressões.

---

## 1. Visão Geral & Arquitetura

```text
[ Arquivo YAML do Sistema + .env ]
                │
                ▼
      [ Orquestrador (CLI) ]  ──► Valida Guardrail (allowedHosts)
                │
    ┌───────────┼───────────┬───────────────┐
    ▼           ▼           ▼               ▼
[Bot 1:     [Bot 2:     [Bot 3:         [Opcional:
 Smoke]      Chaos]      Security]       OWASP ZAP]
    │           │           │               │
    └───────────┴───────────┴───────────────┘
                │
                ▼
   [ Sanitizador + Diff de Regressão ]
                │
                ▼
[ reports/<systemId>/<timestamp>/report.html | .md | .json ]
```

---

## 2. Pré-requisitos

- **Node.js 20+** (testado com Node 24) e **npm**
- **Git**
- **Docker** *(opcional — necessário apenas se você habilitar o módulo `zap` via Docker)*

---

## 3. Modo Visual (Painel Web — Windows e Linux)

Para quem prefere **não editar arquivos YAML nem usar comandos avançados no terminal**, o projeto traz um **Painel Web Local** (`http://127.0.0.1:4180`) onde basta preencher o nome do sistema, colar a URL de homologação, escolher os bots e clicar em **Executar Testes Agora**.

### No Windows (1 clique)

1. Dê dois cliques no arquivo **`iniciar-painel.bat`** na pasta do projeto (na primeira vez ele instala as dependências e o Chromium automaticamente).
2. O navegador abrirá o painel sozinho.

### No Linux (1 comando ou atalho na área de trabalho)

1. Dê permissão de execução ao script na primeira vez:
   ```bash
   chmod +x iniciar-painel.sh
   ./iniciar-painel.sh
   ```
   > **Dica para Linux (Ubuntu/Debian/Fedora):** se o Chromium reclamar de bibliotecas gráficas ausentes na máquina, rode uma única vez:
   > `npx playwright install-deps chromium`
2. **Atalho gráfico opcional (Linux):** copie `iniciar-painel.desktop.example` para `~/Desktop/iniciar-painel.desktop`, ajuste o caminho em `Exec=` e marque como executável (`chmod +x ~/Desktop/iniciar-painel.desktop`).

### Abrindo direto pelo npm (Windows, Linux ou macOS)

```bash
npm run ui -- --open
```

---

## 4. Instalação Manual (Primeiro Uso)

### Windows (PowerShell)

```powershell
npm install
npx playwright install chromium
Copy-Item .env.example .env
```

### Linux / macOS

```bash
npm install
npx playwright install chromium
# No Linux, caso faltem bibliotecas do sistema para o Chromium:
# npx playwright install-deps chromium
cp .env.example .env
```

> **Nota:** o arquivo `.env` está no `.gitignore` e guarda apenas credenciais de teste em homologação.

---

## 5. Teste Rápido em 1 Comando (Demo Local)

O repositório já vem com uma aplicação demo (`demo/server.ts`) contendo falhas intencionais para você validar a ferramenta antes de apontá-la para um sistema real:

```bash
npm run demo:run
```

Para assistir o navegador abrindo e interagindo com as telas em tempo real:

```bash
npm run demo:run -- --headed
```

Esse comando sobe o servidor demo automaticamente na porta `4173`, executa os bots configurados em `configs/demo-local.yaml`, encerra o servidor ao final e salva o relatório em:

```text
reports/demo-local/<YYYYMMDD-HHmmss>/report.html
```

---

## 6. Como Configurar um Sistema Real de Homologação

1. Copie o modelo para criar a configuração do seu sistema:
   - **PowerShell:** `Copy-Item configs/example-homolog.yaml configs/meu-sistema.yaml`
   - **Linux/macOS:** `cp configs/example-homolog.yaml configs/meu-sistema.yaml`
2. Edite `configs/meu-sistema.yaml` e preencha os campos abaixo.
3. Adicione as credenciais de teste no `.env` (sem versionar senhas no YAML).
4. Execute:
   ```bash
   npm run scan -- --config configs/meu-sistema.yaml
   ```

### Referência dos Campos do YAML

| Campo | Obrigatório | Descrição |
| :--- | :---: | :--- |
| `systemId` | Sim | Identificador curto (usado na pasta `reports/<systemId>/`). |
| `systemName` | Sim | Nome amigável exibido no cabeçalho do relatório. |
| `baseUrl` | Sim | URL base do ambiente de homologação (ex.: `https://app.homolog.empresa.local`). |
| `allowedHosts` | Sim | Lista explícita de hosts permitidos (`localhost`, `app.homolog.empresa.local`, `*.homolog.empresa.local`). |
| `routes` | Não | Rotas iniciais visitadas (padrão: `['/']`). O Smoke Bot também descobre links internos. |
| `excludeRoutes` | Não | Rotas ignoradas pelo crawler (ex.: `/logout`, `/sair`). |
| `failOnHigh` | Não | Se `true`, o CLI retorna código `2` quando houver achados `CRITICAL` ou `HIGH`. |
| `auth.enabled` | Não | Ativa/desativa login automático antes dos testes. |
| `auth.loginPath` | Não | Caminho da página de login (padrão: `/login`). |
| `auth.usernameSelector` | Não | Seletor CSS do campo de usuário/e-mail. |
| `auth.passwordSelector` | Não | Seletor CSS do campo de senha. |
| `auth.submitSelector` | Não | Seletor CSS do botão de enviar o formulário de login. |
| `auth.successUrlIncludes` | Não | Trecho de URL esperado após login bem-sucedido (opcional). |
| `auth.profiles` | Não | Lista de perfis (`role`, `username`, `password`) — use `${VAR}` para puxar do `.env`. |
| `bots.smoke.enabled` | Não | Ativa o Bot 1 (padrão: `true`). `maxPages` (15) e `slowThresholdMs` (4000). |
| `bots.chaos.enabled` | Não | Ativa o Bot 2 (padrão: `true`). `maxForms` (10), `maxRandomClicks` (15) e `destructiveDenyKeywords`. |
| `bots.security.enabled` | Não | Ativa o Bot 3 (padrão: `true`). |
| `bots.security.protectedRoutes` | Não | Lista de `{ path, allowedRoles, deniedContentIndicators }` para testar autenticação e RBAC. |
| `bots.security.apiCheckPaths` | Não | Endpoints extras usados na verificação defensiva de CORS. |
| `bots.security.zap.enabled` | Não | Ativa varredura baseline do OWASP ZAP via Docker (padrão: `false`). |

### Dica Rápida: Como Encontrar os Seletores CSS de Login

1. Abra a tela de login do seu sistema no navegador e pressione `F12` (DevTools).
2. Clique com o botão direito no campo de usuário/e-mail -> **Inspecionar**.
3. Veja o atributo `name`, `id` ou `type` do `<input>` (por exemplo, `input[name="email"]` ou `#usuario`) e coloque em `usernameSelector`, repetindo para `passwordSelector` e `submitSelector`.

---

## 7. O Que Cada Bot Faz

- **Bot 1 — Smoke & Saúde Técnica (`smoke`)**:
  - Autentica com o perfil principal, navega pelas rotas configuradas e descobre links internos na mesma origem.
  - Detecta exceções JS não tratadas (`pageerror`), erros no console (`console.error`), respostas HTTP `5xx` e `404`, falhas de rede, imagens quebradas (`naturalWidth === 0`) e carregamento lento acima de `slowThresholdMs`.
- **Bot 2 — Caos / Usuário Destrutivo (`chaos`)**:
  - Simula usuários tentando quebrar formulários e fluxos usando **apenas valores de borda benignos** (campos vazios, espaços, textos longos com prefixo `[BOT-QA]`, Unicode/emojis, números negativos, e-mails e datas inválidas — sem payloads ofensivos).
  - Testa duplo clique rápido no envio, `reload()` (`F5`), `Voltar`/`Avançar` e cliques exploratórios em botões visíveis, **pulando automaticamente** botões que contenham palavras de `destructiveDenyKeywords` (como `"excluir"`, `"deletar"`, `"pagar"`, `"logout"`).
- **Bot 3 — Segurança Defensiva / AppSec (`security`)**:
  - Audita headers de segurança (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`, `Strict-Transport-Security` em HTTPS e exposição de `X-Powered-By`/`Server`).
  - Audita cookies (`HttpOnly`, `Secure` em HTTPS e `SameSite`), armazenamento em `localStorage`/`sessionStorage`, higiene anti-CSRF, *Mixed Content* e método `TRACE`.
  - Verifica reflexão permissiva de `CORS` com credenciais em `/` e `apiCheckPaths`.
  - Procura vazamento acidental de *stack traces* (Node.js, Python, Java, .NET, SQL) e campos sensíveis em respostas JSON.
  - Testa acesso sem autenticação e troca de perfil (**RBAC**) nas rotas listadas em `protectedRoutes`, explicando em linguagem simples como um invasor poderia explorar cada brecha.
- **Bot 4 — Estresse & Carga (`stress`)**:
  - Simula múltiplos usuários simultâneos (`virtualUsers`, máx. `50`) por tempo controlado (`durationSeconds`, máx. `60s`, teto de `2000` requisições) e abre múltiplas abas paralelas no navegador (`concurrentBrowserTabs`, máx. `5`).
  - Mede `RPS`, percentis `P50` / `P95` / `P99`, taxa de erro (`5xx` / timeouts) e degradação progressiva ao longo da execução.
  - Possui **Circuit Breaker automático**: se a taxa de falha passar de 60% após a janela inicial, interrompe a carga imediatamente para proteger o ambiente de homologação.
- **OWASP ZAP Baseline (`zap`, opcional)**:
  - Executa `ghcr.io/zaproxy/zaproxy:stable` via Docker quando `bots.security.zap.enabled: true` e incorpora os alertas ao mesmo relatório unificado.

---

## 8. Comandos do Dia a Dia (Cola Rápida)

```bash
# Abrir o painel visual no navegador (Windows/Linux/macOS)
npm run ui -- --open

# Executar a suíte completa contra um sistema configurado
npm run scan -- --config configs/meu-sistema.yaml

# Rodar apenas bots específicos (smoke, chaos, security, stress, zap)
npm run scan -- --config configs/meu-sistema.yaml --bots smoke,stress

# Acompanhar visualmente no navegador aberto
npm run scan -- --config configs/meu-sistema.yaml --headed

# Salvar relatórios em uma pasta específica
npm run scan -- --config configs/meu-sistema.yaml --out ./meus-relatorios

# Retornar código de saída 2 se houver falha CRITICAL ou HIGH (útil em CI/CD)
npm run scan -- --config configs/meu-sistema.yaml --fail-on-high

# Rodar o servidor demo + suíte completa em 1 comando
npm run demo:run

# Validar tipagem TypeScript e testes unitários do núcleo
npm run typecheck
npm test
```

---

## 9. Como Ler o Relatório e Regressões

Cada execução cria uma pasta `reports/<systemId>/<YYYYMMDD-HHmmss>/` com:

- `report.html`: relatório visual interativo com filtros por **Severidade**, **Bot** e **Status de regressão**, além de thumbnails clicáveis.
- `report.md`: resumo em Markdown ideal para colar em PRs, Teams, Slack ou Jira.
- `report.json`: saída estruturada para automações.
- `screenshots/`: capturas de tela dos momentos em que falhas visuais/funcionais ocorreram.
- `reports/<systemId>/latest.json`: referência da última execução usada para calcular regressões.

### Severidades e Status Geral

- **Severidades:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.
- **Status Geral:**
  - `REPROVADO`: há ao menos 1 achado `CRITICAL` ou `HIGH`.
  - `ATENÇÃO`: não há `CRITICAL`/`HIGH`, mas há achados `MEDIUM`.
  - `APROVADO`: apenas `LOW`/`INFO` ou nenhum achado.
- **Tags de Regressão (`diffStatus`):**
  - `BASELINE`: primeira execução registrada para o `systemId`.
  - `NEW`: falha nova que não existia na execução anterior (`latest.json`).
  - `PERSISTENT`: falha que continua aberta desde a execução anterior.
  - `fixedFindings`: lista de falhas que existiam na execução anterior e não ocorreram mais nesta rodada.

---

## 10. Regras de Segurança e Guardrails

1. **Trava rígida de ambiente (`allowedHosts`)**: o orquestrador aborta antes de abrir o navegador se o host de `baseUrl` não estiver autorizado, rejeita `*` amplo e bloqueia hosts com prefixo `prod.`, `producao.` ou `production.` sem correspondência exata explícita.
2. **Contas e dados exclusivos de QA**: utilize apenas usuários sintéticos de homologação no `.env`; registros gerados pelo Bot 2 usam o prefixo `[BOT-QA]`.
3. **Proteção contra cliques destrutivos**: configure `destructiveDenyKeywords` no YAML para impedir cliques em botões críticos (exclusão, pagamento, cancelamento, logout).
4. **Sanitização automática de segredos**: antes de salvar relatórios, `src/core/sanitizer.ts` mascara `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, tokens Bearer/JWT e parâmetros de senha com `[REDACTED]`.

---

## 11. Estrutura do Projeto (Guia para Manutenção)

```text
.
├── iniciar-painel.bat              # Atalho 1-clique para Windows
├── iniciar-painel.sh               # Atalho para Linux/macOS (LF)
├── iniciar-painel.desktop.example  # Modelo de atalho gráfico (.desktop) para Linux
├── configs/
│   ├── demo-local.yaml             # Configuração pronta para testar contra demo/server.ts
│   └── example-homolog.yaml        # Modelo comentado para novos sistemas da equipe
├── demo/
│   └── server.ts                   # Servidor HTTP demo com falhas propositais
├── scripts/
│   └── run-demo.ts                 # Sobe demo/server.ts, roda o scan e encerra o servidor
├── src/
│   ├── cli.ts                      # Parser de argumentos e saída no terminal
│   ├── types.ts                    # Interfaces TypeScript compartilhadas
│   ├── core/
│   │   ├── auth.ts                 # Login automático e isolamento de contexto por perfil
│   │   ├── config.ts               # Leitura de YAML, .env e validação com Zod
│   │   ├── guardrail.ts            # Validação da allowlist de homologação
│   │   ├── orchestrator.ts         # Execução sequencial dos bots e geração dos relatórios
│   │   └── sanitizer.ts            # Mascaramento de cookies, tokens e senhas
│   ├── bots/
│   │   ├── botUtils.ts             # Helpers de achados, screenshots e filtros de texto/rota
│   │   ├── smokeBot.ts             # Bot 1: Smoke, crawler e saúde técnica
│   │   ├── chaosBot.ts             # Bot 2: Formulários, duplo clique, navegação e exploração
│   │   ├── securityBot.ts          # Bot 3: Headers, cookies, CORS, stack traces e RBAC
│   │   ├── stressBot.ts            # Bot 4: Teste de estresse, carga HTTP e abas simultâneas
│   │   └── zapRunner.ts            # Runner opcional do OWASP ZAP via Docker
│   ├── reporting/
│   │   ├── diffHelper.ts           # Fingerprints e comparativo de regressões (latest.json)
│   │   ├── htmlReporter.ts         # Gerador do report.html
│   │   └── markdownReporter.ts     # Gerador do report.md
│   └── ui/
│       ├── server.ts               # Servidor HTTP local do painel (127.0.0.1:4180)
│       └── public/                 # Interface HTML/CSS/JS acessível com suporte a modo escuro
└── tests/
    ├── core.test.ts                # Testes unitários (guardrail, sanitizer, config, diffHelper)
    └── ui.test.ts                  # Testes do servidor do painel visual e segurança de rotas
```

---

## 12. Exemplo de Integração em CI/CD (GitHub Actions)

```yaml
name: QA & Security Homologação

on:
  workflow_dispatch:

jobs:
  qa-sec-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci
      - run: npx playwright install chromium --with-deps
      - name: Rodar suíte em homologação
        env:
          HOMOLOG_ADMIN_USER: ${{ secrets.HOMOLOG_ADMIN_USER }}
          HOMOLOG_ADMIN_PASS: ${{ secrets.HOMOLOG_ADMIN_PASS }}
          HOMOLOG_USER_EMAIL: ${{ secrets.HOMOLOG_USER_EMAIL }}
          HOMOLOG_USER_PASS: ${{ secrets.HOMOLOG_USER_PASS }}
        run: npm run scan -- --config configs/meu-sistema.yaml --fail-on-high
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: qa-sec-reports
          path: reports/
```

---

## 13. Solução de Problemas Comuns (FAQ)

- **`[ERRO] Guardrail de segurança: o host ... não está na lista de homologação permitida`**  
  Adicione o domínio de homologação em `allowedHosts` no YAML do sistema. Nunca utilize `*` isolado.
- **`Variável de ambiente "..." não definida para interpolação`**  
  Verifique se você criou o arquivo `.env` na raiz (baseado no `.env.example`) e preencheu todas as variáveis `${...}` usadas no YAML.
- **Erro do Playwright informando que o executável do Chromium não foi encontrado**  
  Rode `npx playwright install chromium` antes de executar `npm run scan` ou `npm run demo:run`.
- **O bot não conseguiu logar na aplicação**  
  Confira se `auth.loginPath`, `usernameSelector`, `passwordSelector` e `submitSelector` correspondem aos elementos reais da tela de login e teste visualmente com `--headed`.
- **OWASP ZAP foi ignorado com aviso `Docker indisponível`**  
  Certifique-se de que o Docker Desktop / daemon Docker esteja iniciado antes de rodar com `bots.security.zap.enabled: true`.
- **Muitos alertas de carregamento lento (`LOW`)**  
  Ajuste `bots.smoke.slowThresholdMs` no YAML conforme a latência normal do ambiente de homologação.
