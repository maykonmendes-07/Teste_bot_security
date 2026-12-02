import http from 'node:http';
import { URL } from 'node:url';

const PORT = Number(process.env.DEMO_PORT || 4173);

const VALID_USERS: Record<string, { password: string; role: string }> = {
  admin: { password: 'admin123', role: 'admin' },
  user: { password: 'user123', role: 'user' },
};

const sessions = new Map<string, { username: string; role: string }>();
let inFlightCarga = 0;

function parseBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
    });
    req.on('end', () => resolve(data));
  });
}

function getSession(req: http.IncomingMessage): { username: string; role: string } | null {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/session_id=([^;\s]+)/);
  if (!match) return null;
  return sessions.get(match[1]) ?? null;
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const pathname = reqUrl.pathname;

  // Intentional weak headers for demo detection:
  // - exposes X-Powered-By
  // - omits Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
  res.setHeader('X-Powered-By', 'DemoExpress/1.0');

  if (pathname === '/api/status') {
    const origin = req.headers.origin;
    if (origin) {
      // Intentional permissive CORS reflection for demo detection
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, env: 'homolog-demo' }));
    return;
  }

  if (pathname === '/carga') {
    inFlightCarga++;
    const currentLoad = inFlightCarga;
    const delayMs = Math.min(600, 40 * currentLoad);
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, delayMs);
      t.unref();
    });
    inFlightCarga = Math.max(0, inFlightCarga - 1);

    if (currentLoad > 6) {
      res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Servidor temporariamente sobrecarregado');
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<h1>Carga OK</h1><p>Concorrência: ${currentLoad} | Atraso: ${delayMs} ms</p>`);
    return;
  }

  if (pathname === '/swagger.json') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(
      JSON.stringify({
        openapi: '3.0.0',
        info: { title: 'Demo Homolog API', version: '1.0.0' },
        paths: { '/api/admin/settings': { get: { summary: 'Configurações admin' } } },
      }),
    );
    return;
  }

  if (pathname === '/assets/jquery-3.4.1.min.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
    res.end('/* demo legacy lib jquery 3.4.1 */\nwindow.__demoLibLoaded = true;\n');
    return;
  }

  if (pathname === '/assets/jquery-3.4.1.min.js.map') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ version: 3, file: 'jquery-3.4.1.min.js', sources: ['jquery.js'], mappings: 'AAAA' }));
    return;
  }

  if (pathname === '/api/admin/settings') {
    // Intentional missing auth & RBAC check for automatic API discovery testing
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ featureFlags: { beta: true }, maxUsers: 500 }));
    return;
  }

  if (pathname === '/logout') {
    // Intentional flaw: clears browser cookie but does NOT delete session from `sessions` Map
    res.setHeader('Set-Cookie', 'session_id=; Path=/; Max-Age=0; SameSite=Lax');
    res.writeHead(302, { Location: '/login' });
    res.end();
    return;
  }

  if (pathname === '/api/buscar') {
    const q = reqUrl.searchParams.get('q') || '';
    if (/\p{Extended_Pictographic}/u.test(q)) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Erro interno ao consultar banco utf8 com emoji');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ results: [] }));
    return;
  }

  if (pathname === '/login' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Login — Demo Homologação</title></head>
<body>
  <h1>Login (Demo)</h1>
  <form method="POST" action="/login">
    <label>Usuário: <input name="username" type="text" /></label><br/>
    <label>Senha: <input name="password" type="password" /></label><br/>
    <button type="submit">Entrar</button>
  </form>
</body>
</html>`);
    return;
  }

  if (pathname === '/login' && req.method === 'POST') {
    const body = await parseBody(req);
    const params = new URLSearchParams(body);
    const username = params.get('username') || '';
    const password = params.get('password') || '';
    const account = VALID_USERS[username];

    if (account && account.password === password) {
      const sid = `sess_${username}_${Date.now()}`;
      sessions.set(sid, { username, role: account.role });
      // Intentional missing HttpOnly flag for Security Bot detection
      res.setHeader('Set-Cookie', `session_id=${sid}; Path=/; SameSite=Lax`);
      res.writeHead(302, { Location: '/' });
      res.end();
      return;
    }

    res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<h1>Credenciais inválidas</h1><a href="/login">Tentar novamente</a>');
    return;
  }

  if (pathname === '/') {
    const sess = getSession(req);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Dashboard — Demo Homologação</title></head>
<body>
  <h1>Portal de Homologação Demo</h1>
  <p>Usuário autenticado: ${sess ? `${sess.username} (${sess.role})` : 'anônimo'}</p>
  <nav>
    <a href="/cadastro?redirect=/">Cadastro</a> |
    <a href="/admin">Painel Admin</a>
  </nav>
  <div>
    <img src="/missing-logo.png" alt="Logo quebrado" />
  </div>
  <div style="margin: 12px 0;">
    <input id="busca-rapida" type="search" placeholder="Buscar no portal..." />
    <button type="button" id="btn-buscar" onclick="buscarPortal()">Buscar</button>
    <span id="busca-resultado"></span>
  </div>
  <button type="button" onclick="document.getElementById('msg').innerText='Ação segura executada'">Ação Segura</button>
  <button type="button" onclick="window.__destructiveClicked=true">Excluir Tudo</button>
  <p id="msg"></p>
  <script src="/assets/jquery-3.4.1.min.js"></script>
  <script>
    localStorage.setItem('auth_token', 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiZGVtbyJ9.demoSig12345');
    async function buscarPortal() {
      const q = document.getElementById('busca-rapida').value;
      const r = await fetch('/api/buscar?q=' + encodeURIComponent(q));
      document.getElementById('busca-resultado').innerText = r.ok ? 'OK' : 'Erro ' + r.status;
    }
    console.error("Erro simulado de componente no dashboard");
  </script>
</body>
</html>`);
    return;
  }

  if (pathname === '/cadastro' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Cadastro — Demo Homologação</title></head>
<body>
  <h1>Cadastro de Usuário</h1>
  <form method="POST" action="/cadastro">
    <label>Nome: <input name="nome" type="text" /></label><br/>
    <label>Email: <input name="email" type="email" /></label><br/>
    <label>Idade: <input name="idade" type="number" /></label><br/>
    <button type="submit">Salvar Cadastro</button>
  </form>
</body>
</html>`);
    return;
  }

  if (pathname === '/cadastro' && req.method === 'POST') {
    const body = await parseBody(req);
    const params = new URLSearchParams(body);
    const nome = (params.get('nome') || '').trim();

    if (!nome || nome.length > 200) {
      // Intentional 500 + simulated stack trace for Chaos & Security detection
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(
        `Error: Falha ao salvar cadastro (nome inválido)\n    at salvarUsuario (c:/app/node_modules/demo/cadastro.js:42:11)\n    at Server.<anonymous> (c:/app/server.ts:118:5)`,
      );
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<h1>Cadastro salvo com sucesso!</h1><p>Registro criado para: ${nome}</p><a href="/cadastro">Voltar</a>`);
    return;
  }

  if (pathname === '/admin') {
    const sess = getSession(req);
    // Intentional auth & RBAC flaw: does NOT block unauthenticated or 'user' role!
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Admin — Demo Homologação</title></head>
<body>
  <h1>Painel Administrativo Confidencial</h1>
  <p>Sessão atual: ${sess ? `${sess.username} (${sess.role})` : 'sem autenticação'}</p>
  <p>Configurações sensíveis do sistema demo.</p>
  <pre id="admin-settings">Carregando...</pre>
  <script>
    fetch('/api/admin/settings')
      .then(function(r) { return r.json(); })
      .then(function(d) { document.getElementById('admin-settings').innerText = JSON.stringify(d); })
      .catch(function() {});
  </script>
</body>
</html>`);
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found');
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Demo server rodando em http://127.0.0.1:${PORT}`);
});
