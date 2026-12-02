import tls from 'node:tls';
import { createAuthenticatedContext } from '../../core/auth.js';
import { sanitizeHeaders } from '../../core/sanitizer.js';
import { buildFinding } from '../botUtils.js';
import type { SecurityRuleContext } from './types.js';

const SENSITIVE_QUERY_PARAM_NAMES = new Set([
  'password',
  'passwd',
  'pass',
  'senha',
  'token',
  'access_token',
  'refresh_token',
  'secret',
  'api_key',
  'apikey',
  'cpf',
  'cnpj',
  'cvv',
]);

/** Avalia validade e confiança de um certificado TLS somente pelos metadados públicos. */
export function evaluateTlsCertStatus(
  validTo: string | undefined,
  authorized: boolean,
  authError?: string,
  nowMs: number = Date.now(),
): { issue: 'expired' | 'expiring_soon' | 'untrusted' | null; daysRemaining: number | null; authError?: string } {
  let daysRemaining: number | null = null;
  if (validTo) {
    const expMs = Date.parse(validTo);
    if (!Number.isNaN(expMs)) {
      daysRemaining = Math.floor((expMs - nowMs) / (1000 * 60 * 60 * 24));
      if (expMs <= nowMs) {
        return { issue: 'expired', daysRemaining, authError };
      }
      if (daysRemaining <= 15) {
        return { issue: 'expiring_soon', daysRemaining, authError };
      }
    }
  }

  if (!authorized) {
    return { issue: 'untrusted', daysRemaining, authError };
  }

  return { issue: null, daysRemaining };
}

/** Detecta nomes de parâmetros sensíveis trafegando na query string de URLs descobertas. */
export function findSensitiveQueryParams(urls: string[]): Array<{ url: string; params: string[] }> {
  const results: Array<{ url: string; params: string[] }> = [];
  const seen = new Set<string>();

  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const found: string[] = [];
      parsed.searchParams.forEach((_val, key) => {
        if (SENSITIVE_QUERY_PARAM_NAMES.has(key.toLowerCase()) && !found.includes(key)) {
          found.push(key);
        }
      });
      if (found.length > 0) {
        const cleanLocation = `${parsed.origin}${parsed.pathname}`;
        const key = `${cleanLocation}::${found.sort().join(',')}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({ url: cleanLocation, params: found });
        }
      }
    } catch {
      // ignore malformed URL
    }
  }

  return results;
}

async function inspectTlsCertificate(urlObj: URL): Promise<{
  issue: 'expired' | 'expiring_soon' | 'untrusted' | null;
  daysRemaining: number | null;
  validTo?: string;
  subjectCn?: string;
  authError?: string;
} | null> {
  const port = urlObj.port ? Number(urlObj.port) : 443;
  const host = urlObj.hostname;

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const validTo = cert?.valid_to;
          const subjectCn = typeof cert?.subject?.CN === 'string' ? cert.subject.CN : undefined;
          const status = evaluateTlsCertStatus(
            validTo,
            socket.authorized,
            socket.authorizationError ? String(socket.authorizationError) : undefined,
          );
          socket.end();
          resolve({ ...status, validTo, subjectCn });
        } catch {
          socket.destroy();
          resolve(null);
        }
      },
    );

    socket.setTimeout(5000, () => {
      socket.destroy();
      resolve(null);
    });
    socket.on('error', () => {
      socket.destroy();
      resolve(null);
    });
  });
}

export async function runA04CryptoRules(ruleCtx: SecurityRuleContext): Promise<void> {
  const { ctx, baseUrlObj, isHttps, isLocalhost, findings, notes } = ruleCtx;
  const { config, browser, sharedState } = ctx;

  // 1. Insecure HTTP Transport for Login
  if (!isHttps && !isLocalhost && config.auth?.enabled) {
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Conexão Segura',
        owasp2025: 'A04:2025',
        ruleId: 'SEC-A04-HTTP-LOGIN',
        severity: 'HIGH',
        title: 'O sistema pede login sem conexão criptografada HTTPS',
        technicalTitle: 'Autenticação trafegando sobre HTTP não criptografado',
        description:
          'A página de login não usa cadeado HTTPS, fazendo com que usuário e senha viajem em texto aberto pela rede.',
        technicalDetails: `baseUrl="${config.baseUrl}" usa protocolo HTTP com autenticação habilitada.`,
        attackerImpact:
          'Alguém conectado na mesma rede (Wi-Fi compartilhado ou roteador intermediário) pode interceptar as senhas digitadas no login.',
        url: config.baseUrl,
        recommendation: 'Publicar o ambiente de homologação atrás de HTTPS válido antes de usar credenciais reais ou compartilhadas.',
      }),
    );
  }

  // 2. HSTS & TLS Certificate Audit on HTTPS targets
  if (isHttps) {
    const unauthContext = await browser.newContext({ ignoreHTTPSErrors: true });
    try {
      const res = await unauthContext.request.get(config.baseUrl, { timeout: 10000 });
      const headers = res.headers();
      if (!headers['strict-transport-security']) {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Conexão Segura',
            owasp2025: 'A04:2025',
            ruleId: 'SEC-A04-NO-HSTS',
            severity: 'MEDIUM',
            title: 'O site não obriga o navegador a usar sempre conexão segura (cadeado HTTPS)',
            technicalTitle: 'Ausência de Strict-Transport-Security (HSTS) em ambiente HTTPS',
            description:
              'Mesmo usando endereço seguro (HTTPS), o servidor não avisa o navegador para sempre exigir conexão criptografada nas próximas visitas.',
            technicalDetails: `A URL HTTPS ${config.baseUrl} não retornou o cabeçalho Strict-Transport-Security.`,
            attackerImpact:
              'Em redes públicas, um atacante pode tentar rebaixar a primeira visita do usuário de HTTPS para HTTP comum para observar o tráfego.',
            url: config.baseUrl,
            recommendation: 'Habilitar HSTS (Strict-Transport-Security) no servidor ou proxy HTTPS.',
            evidence: { headers: sanitizeHeaders(headers) },
          }),
        );
      }
    } catch {
      // ignore
    } finally {
      await unauthContext.close().catch(() => undefined);
    }

    if (!isLocalhost) {
      const tlsAudit = await inspectTlsCertificate(baseUrlObj);
      if (tlsAudit?.issue === 'expired') {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Certificado Digital',
            owasp2025: 'A04:2025',
            ruleId: 'SEC-A04-TLS-EXPIRED',
            severity: 'HIGH',
            title: 'O certificado de segurança (HTTPS) do site está vencido',
            technicalTitle: `Certificado TLS expirado em ${tlsAudit.validTo || 'data desconhecida'}`,
            description:
              'O certificado digital que garante o cadeado HTTPS venceu, fazendo o navegador alertar os usuários de que a conexão não é segura.',
            technicalDetails: `Host ${baseUrlObj.hostname} apresentou certificado vencido (valid_to=${tlsAudit.validTo ?? 'N/A'}).`,
            attackerImpact:
              'Usuários acostumados a ignorar avisos de certificado vencido ficam vulneráveis a interceptação de tráfego (Man-in-the-Middle).',
            url: config.baseUrl,
            recommendation: 'Renovar imediatamente o certificado TLS/SSL do servidor ou configurar renovação automática.',
            evidence: tlsAudit,
          }),
        );
      } else if (tlsAudit?.issue === 'untrusted') {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Certificado Digital',
            owasp2025: 'A04:2025',
            ruleId: 'SEC-A04-TLS-UNTRUSTED',
            severity: 'MEDIUM',
            title: 'O certificado HTTPS não é reconhecido como confiável pelo navegador',
            technicalTitle: `Certificado TLS não confiável/autoassinado (${tlsAudit.authError || 'untrusted'})`,
            description:
              'O sistema usa um certificado que não foi assinado por uma autoridade confiável pública ou cadeia corporativa instalada.',
            technicalDetails: `Erro de verificação TLS em ${baseUrlObj.hostname}: ${tlsAudit.authError || 'desconhecido'}.`,
            attackerImpact:
              'Visitantes não conseguem distinguir entre o servidor oficial e um possível servidor falso na rede.',
            url: config.baseUrl,
            recommendation: 'Instalar certificado TLS válido com cadeia completa emitida por autoridade confiável.',
            evidence: tlsAudit,
          }),
        );
      } else if (tlsAudit?.issue === 'expiring_soon') {
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Certificado Digital',
            owasp2025: 'A04:2025',
            ruleId: 'SEC-A04-TLS-EXPIRING',
            severity: 'MEDIUM',
            title: `O certificado HTTPS vence em breve (${tlsAudit.daysRemaining} dia(s))`,
            technicalTitle: `Certificado TLS próximo do vencimento (${tlsAudit.daysRemaining} dia(s))`,
            description:
              'O certificado de criptografia do servidor está perto da data de expiração e pode derrubar o acesso seguro dos usuários.',
            technicalDetails: `Certificado de ${baseUrlObj.hostname} vence em ${tlsAudit.validTo} (${tlsAudit.daysRemaining} dias restantes).`,
            attackerImpact:
              'Quando vencer, os navegadores bloquearão a tela com erro grave de segurança.',
            url: config.baseUrl,
            recommendation: 'Programar a renovação do certificado TLS antes da data limite.',
            evidence: tlsAudit,
          }),
        );
      }
    }
  }

  // 3. Cookie Secure Flag Audit in HTTPS
  if (isHttps && config.auth?.enabled && config.auth.profiles.length > 0) {
    const primaryContext = await createAuthenticatedContext(browser, config, undefined, {
      cache: sharedState.authStateCache,
    });
    try {
      const cookies = await primaryContext.cookies();
      for (const cookie of cookies) {
        if (!cookie.secure) {
          findings.push(
            buildFinding({
              bot: 'security',
              category: 'Sessão e Cookies',
              owasp2025: 'A04:2025',
              ruleId: 'SEC-A04-COOKIE-NO-SECURE',
              severity: 'HIGH',
              title: 'O dado de sessão pode trafegar fora de conexão criptografada',
              technicalTitle: `Cookie "${cookie.name}" sem flag Secure em HTTPS`,
              description:
                'Mesmo o site usando conexão segura (HTTPS), esse cookie não está travado para viajar somente por conexão protegida.',
              technicalDetails: `Cookie "${cookie.name}" em HTTPS possui secure=false.`,
              attackerImpact:
                'Se o usuário acessar qualquer link HTTP antigo do mesmo domínio em uma rede pública, o cookie de sessão pode vazar em texto aberto.',
              url: config.baseUrl,
              recommendation: 'Ativar a opção Secure=true em todos os cookies de autenticação em ambiente HTTPS.',
              evidence: { cookieName: cookie.name, secure: cookie.secure, sameSite: cookie.sameSite },
            }),
          );
        }
      }
    } finally {
      await primaryContext.close().catch(() => undefined);
    }
  }

  // 4. Passive Sensitive Field Exposure in JSON Responses
  const reportedJsonKeys = new Set<string>();
  for (const record of sharedState.capturedResponses) {
    if (!record.bodySnippet) continue;
    const jsonSensitiveMatch = record.bodySnippet.match(
      /"(password|passwordHash|senha|privateKey|secretKey|secret|apiKey|api_key)"\s*:/i,
    );
    if (jsonSensitiveMatch) {
      const dedupKey = `${record.url}::json-sensitive::${jsonSensitiveMatch[1].toLowerCase()}`;
      if (!reportedJsonKeys.has(dedupKey)) {
        reportedJsonKeys.add(dedupKey);
        findings.push(
          buildFinding({
            bot: 'security',
            category: 'Exposição de Dados na API',
            owasp2025: 'A04:2025',
            ruleId: 'SEC-A04-JSON-SENSITIVE-KEY',
            severity: 'HIGH',
            title: 'O servidor enviou campos sensíveis (como senha ou chave) nas respostas da API',
            technicalTitle: `Chave sensível detectada em resposta JSON ("${jsonSensitiveMatch[1]}")`,
            description:
              'Uma resposta de dados da aplicação incluiu um campo que parece guardar senha ou chave secreta.',
            technicalDetails: `Endpoint ${record.url} (HTTP ${record.status}) retornou a propriedade JSON "${jsonSensitiveMatch[1]}".`,
            attackerImpact:
              'Qualquer pessoa que inspecionar o tráfego da tela (ou um usuário com acesso parcial) pode visualizar senhas, hashes ou chaves privadas retornadas pela API.',
            url: record.url,
            recommendation:
              'Remover campos sensíveis (senha, hash, segredo, chave de API) dos objetos enviados pelo backend antes de responder ao frontend.',
            evidence: { status: record.status, exposedKey: jsonSensitiveMatch[1] },
          }),
        );
      }
    }
  }

  // 5. Sensitive params in GET Query Strings
  const candidateUrls = [
    ...sharedState.discoveredUrls,
    ...sharedState.capturedResponses.map((r) => r.url),
  ];
  const sensitiveQueryHits = findSensitiveQueryParams(candidateUrls);
  for (const hit of sensitiveQueryHits.slice(0, 5)) {
    findings.push(
      buildFinding({
        bot: 'security',
        category: 'Dados Sensíveis no Endereço',
        owasp2025: 'A04:2025',
        ruleId: 'SEC-A04-SENSITIVE-QUERY-PARAM',
        severity: 'HIGH',
        title: `Dado sensível trafegando visível no endereço da página (${hit.params.join(', ')})`,
        technicalTitle: `Parâmetro(s) sensível(is) em query string GET: ${hit.params.join(', ')}`,
        description:
          'Informações confidenciais enviadas na URL (depois do "?") ficam gravadas no histórico do navegador, nos logs do servidor e no cabeçalho Referer.',
        technicalDetails: `URL ${hit.url} recebeu parâmetro(s) sensível(is) em query string: ${hit.params.join(', ')} (valores omitidos).`,
        attackerImpact:
          'Qualquer pessoa com acesso ao histórico do computador, proxies ou logs de servidor consegue recuperar esse dado sensível em texto claro.',
        url: hit.url,
        recommendation:
          'Enviar senhas, tokens ou documentos no corpo de requisições POST ou cabeçalhos protegidos, nunca em parâmetros de URL.',
        evidence: { params: hit.params },
      }),
    );
  }

  if (sensitiveQueryHits.length === 0) {
    notes.push('Query strings GET: nenhum parâmetro sensível exposto na URL.');
  }
}
