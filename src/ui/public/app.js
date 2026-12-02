(() => {
  const form = document.getElementById('scanForm');
  const savedConfigsEl = document.getElementById('savedConfigs');
  const systemNameEl = document.getElementById('systemName');
  const systemIdEl = document.getElementById('systemId');
  const baseUrlEl = document.getElementById('baseUrl');
  const allowedHostsEl = document.getElementById('allowedHosts');
  const routesEl = document.getElementById('routes');
  const excludeRoutesEl = document.getElementById('excludeRoutes');
  const prodWarningEl = document.getElementById('prodWarning');

  const authEnabledEl = document.getElementById('authEnabled');
  const authFieldsEl = document.getElementById('authFields');
  const loginPathEl = document.getElementById('loginPath');
  const adminUsernameEl = document.getElementById('adminUsername');
  const adminPasswordEl = document.getElementById('adminPassword');
  const userUsernameEl = document.getElementById('userUsername');
  const userPasswordEl = document.getElementById('userPassword');
  const usernameSelectorEl = document.getElementById('usernameSelector');
  const passwordSelectorEl = document.getElementById('passwordSelector');
  const submitSelectorEl = document.getElementById('submitSelector');
  const successUrlIncludesEl = document.getElementById('successUrlIncludes');

  const botSmokeEl = document.getElementById('botSmoke');
  const botChaosEl = document.getElementById('botChaos');
  const botSecurityEl = document.getElementById('botSecurity');
  const botStressEl = document.getElementById('botStress');
  const stressFieldsEl = document.getElementById('stressFields');
  const stressVirtualUsersEl = document.getElementById('stressVirtualUsers');
  const stressDurationSecondsEl = document.getElementById('stressDurationSeconds');
  const botZapEl = document.getElementById('botZap');
  const headedModeEl = document.getElementById('headedMode');
  const protectedRoutesEl = document.getElementById('protectedRoutes');

  const runBtn = document.getElementById('runBtn');
  const saveBtn = document.getElementById('saveBtn');
  const bannerEl = document.getElementById('banner');
  const liveLogsEl = document.getElementById('liveLogs');
  const runStatusBadgeEl = document.getElementById('runStatusBadge');
  const summaryCardsEl = document.getElementById('summaryCards');
  const reportCtaEl = document.getElementById('reportCta');
  const openReportLinkEl = document.getElementById('openReportLink');
  const openReportPdfLinkEl = document.getElementById('openReportPdfLink');
  const reportsEmptyEl = document.getElementById('reportsEmpty');
  const reportsTableWrapEl = document.getElementById('reportsTableWrap');
  const reportsTableBodyEl = document.getElementById('reportsTableBody');
  const refreshReportsBtn = document.getElementById('refreshReportsBtn');

  let loadedConfigs = [];
  let systemIdEditedManually = false;
  let allowedHostsEditedManually = false;
  let lastAutoHost = '';
  let activeJobId = null;

  // --- Human-in-the-Loop Controls (Approval Gate & Cancel injected safely via DOM API) ---
  const approvalCheckbox = document.createElement('input');
  approvalCheckbox.type = 'checkbox';
  approvalCheckbox.id = 'approvalModeCheck';
  const approvalLabel = document.createElement('label');
  approvalLabel.style.cssText = 'display:inline-flex;align-items:center;gap:8px;margin-top:8px;font-size:0.9rem;cursor:pointer;';
  approvalLabel.append(approvalCheckbox, document.createTextNode('Pedir minha aprovação antes de Caos e Estresse'));
  if (headedModeEl && headedModeEl.parentElement) {
    headedModeEl.parentElement.insertAdjacentElement('afterend', approvalLabel);
  }

  const cancelRunBtn = document.createElement('button');
  cancelRunBtn.type = 'button';
  cancelRunBtn.id = 'cancelRunBtn';
  cancelRunBtn.className = 'btn btn-small';
  cancelRunBtn.textContent = 'Cancelar execução';
  cancelRunBtn.hidden = true;
  cancelRunBtn.style.cssText = 'margin-left:8px;background:#991b1b;color:#fff;border:1px solid #dc2626;';
  if (runStatusBadgeEl && runStatusBadgeEl.parentElement) {
    runStatusBadgeEl.parentElement.append(cancelRunBtn);
  }

  const approvalBox = document.createElement('div');
  approvalBox.id = 'approvalBox';
  approvalBox.hidden = true;
  approvalBox.style.cssText = 'margin:10px 0;padding:12px 14px;border-radius:10px;border:1px solid #eab308;background:rgba(234,179,8,0.14);';
  const approvalTitleEl = document.createElement('div');
  approvalTitleEl.style.cssText = 'font-weight:700;margin-bottom:4px;';
  const approvalDetailsEl = document.createElement('div');
  approvalDetailsEl.style.cssText = 'font-size:0.85rem;margin-bottom:10px;opacity:0.9;';
  const approvalActionsEl = document.createElement('div');
  approvalActionsEl.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;';
  const approveStepBtn = document.createElement('button');
  approveStepBtn.type = 'button';
  approveStepBtn.className = 'btn btn-small';
  approveStepBtn.textContent = 'Aprovar etapa';
  const skipStepBtn = document.createElement('button');
  skipStepBtn.type = 'button';
  skipStepBtn.className = 'btn btn-small';
  skipStepBtn.textContent = 'Pular etapa';
  approvalActionsEl.append(approveStepBtn, skipStepBtn);
  approvalBox.append(approvalTitleEl, approvalDetailsEl, approvalActionsEl);
  if (liveLogsEl && liveLogsEl.parentElement) {
    liveLogsEl.parentElement.insertBefore(approvalBox, liveLogsEl);
  }

  async function sendDecision(action) {
    if (!activeJobId) return;
    approveStepBtn.disabled = true;
    skipStepBtn.disabled = true;
    try {
      await fetch(`/api/runs/${encodeURIComponent(activeJobId)}/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      approvalBox.hidden = true;
      setStatusPill('running', 'Executando...');
    } finally {
      approveStepBtn.disabled = false;
      skipStepBtn.disabled = false;
    }
  }

  approveStepBtn.addEventListener('click', () => sendDecision('approve'));
  skipStepBtn.addEventListener('click', () => sendDecision('skip'));

  cancelRunBtn.addEventListener('click', async () => {
    if (!activeJobId) return;
    cancelRunBtn.disabled = true;
    try {
      await fetch(`/api/runs/${encodeURIComponent(activeJobId)}/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
    } catch {
      // ignore
    }
  });

  // --- Accessible Validation & Live Announcer (per Modern Web Guidance) ---
  const announcer = document.createElement('div');
  announcer.setAttribute('aria-live', 'polite');
  announcer.classList.add('visually-hidden');
  document.body.append(announcer);
  let announceTimer;
  let announcedField;

  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  };

  const spokenText = (node) => {
    const copy = node.cloneNode(true);
    copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
    copy
      .querySelectorAll('[role="img"][aria-label]')
      .forEach((n) => n.replaceWith(`${n.getAttribute('aria-label')}: `));
    return copy.textContent.replace(/\s+/g, ' ').trim();
  };

  const announceError = (el) => {
    const errorEl = document.getElementById(el.dataset.error);
    if (!errorEl) return;
    const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
    clearTimeout(announceTimer);
    announcer.textContent = '';
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = label + spokenText(errorEl);
    }, 500);
  };

  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const flagged = new WeakSet();
  const announced = new WeakSet();
  const dirtyState = new WeakMap();

  const syncAria = (el, announce = false) => {
    if (!el.matches?.('input, select, textarea')) return;
    const invalid = supportsUserInvalid
      ? el.matches(':user-invalid')
      : el.classList.contains('user-invalid-fallback');

    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  };

  form.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el));

  if (!supportsUserInvalid) {
    const updateFallback = (input) => {
      const isValid = input.validity.valid;
      input.classList.toggle('user-invalid-fallback', !isValid);
      input.classList.toggle('user-valid-fallback', isValid);
      syncAria(input, !isValid);
    };

    form.addEventListener(
      'blur',
      (e) => {
        const el = e.target;
        if (!el.checkValidity) return;
        const st = dirtyState.get(el) || { hasInteracted: false, hasBlurred: false };
        st.hasBlurred = true;
        dirtyState.set(el, st);
        if (st.hasInteracted) updateFallback(el);
      },
      true,
    );

    form.addEventListener('input', (e) => {
      const el = e.target;
      if (!el.checkValidity) return;
      const st = dirtyState.get(el) || { hasInteracted: false, hasBlurred: false };
      st.hasInteracted = true;
      dirtyState.set(el, st);
      if (st.hasBlurred) updateFallback(el);
    });

    form.addEventListener(
      'invalid',
      (e) => {
        const el = e.target;
        dirtyState.set(el, { hasInteracted: true, hasBlurred: true });
        updateFallback(el);
      },
      true,
    );
  } else {
    form.addEventListener('blur', (e) => syncAria(e.target, true), true);
    form.addEventListener('input', (e) => {
      if (e.target.hasAttribute('aria-invalid')) syncAria(e.target);
    });
    form.addEventListener('change', (e) => syncAria(e.target, true), true);
    form.addEventListener(
      'invalid',
      (e) => {
        announced.add(e.target);
        syncAria(e.target);
      },
      true,
    );
  }

  // --- Form helpers ---
  function showBanner(type, message) {
    bannerEl.className = `banner ${type}`;
    bannerEl.textContent = message;
    bannerEl.hidden = false;
    bannerEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function clearBanner() {
    bannerEl.hidden = true;
    bannerEl.textContent = '';
  }

  function toSlug(value) {
    return value
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48);
  }

  function linesToArray(text) {
    return text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  systemNameEl.addEventListener('input', () => {
    if (!systemIdEditedManually) {
      systemIdEl.value = toSlug(systemNameEl.value);
    }
  });

  systemIdEl.addEventListener('input', () => {
    systemIdEditedManually = systemIdEl.value.trim().length > 0;
  });

  baseUrlEl.addEventListener('input', () => {
    const raw = baseUrlEl.value.trim();
    prodWarningEl.hidden = true;
    try {
      const parsed = new URL(raw);
      const host = parsed.hostname.toLowerCase();
      if (/^(prod|producao|production)\./i.test(host)) {
        prodWarningEl.hidden = false;
      }
      if (!allowedHostsEditedManually || allowedHostsEl.value.trim() === '' || allowedHostsEl.value.trim() === lastAutoHost) {
        if (host) {
          allowedHostsEl.value = host;
          lastAutoHost = host;
          allowedHostsEditedManually = false;
        }
      }
    } catch {
      // incomplete URL while typing
    }
  });

  allowedHostsEl.addEventListener('input', () => {
    const val = allowedHostsEl.value.trim();
    allowedHostsEditedManually = val.length > 0 && val !== lastAutoHost;
  });

  authEnabledEl.addEventListener('change', () => {
    authFieldsEl.hidden = !authEnabledEl.checked;
  });

  botStressEl.addEventListener('change', () => {
    stressFieldsEl.hidden = !botStressEl.checked;
  });

  function collectPayload() {
    const bots = [];
    if (botSmokeEl.checked) bots.push('smoke');
    if (botChaosEl.checked) bots.push('chaos');
    if (botSecurityEl.checked) bots.push('security');
    if (botStressEl.checked) bots.push('stress');
    if (botZapEl.checked) bots.push('zap');

    const vus = Math.min(50, Math.max(1, Number(stressVirtualUsersEl.value) || 8));
    const secs = Math.min(60, Math.max(1, Number(stressDurationSecondsEl.value) || 6));

    return {
      systemId: systemIdEl.value.trim(),
      systemName: systemNameEl.value.trim(),
      baseUrl: baseUrlEl.value.trim(),
      allowedHosts: linesToArray(allowedHostsEl.value),
      routes: linesToArray(routesEl.value).length ? linesToArray(routesEl.value) : ['/'],
      excludeRoutes: linesToArray(excludeRoutesEl.value),
      protectedRoutes: linesToArray(protectedRoutesEl.value),
      bots,
      headed: headedModeEl.checked,
      approvalMode: approvalCheckbox.checked ? 'ask-before-heavy' : 'auto',
      stress: {
        virtualUsers: vus,
        durationSeconds: secs,
        maxRequests: 120,
      },
      auth: {
        enabled: authEnabledEl.checked,
        loginPath: loginPathEl.value.trim() || '/login',
        usernameSelector: usernameSelectorEl.value.trim() || 'input[name="email"], input[name="username"]',
        passwordSelector: passwordSelectorEl.value.trim() || 'input[type="password"]',
        submitSelector: submitSelectorEl.value.trim() || 'button[type="submit"], input[type="submit"]',
        successUrlIncludes: successUrlIncludesEl.value.trim() || undefined,
        adminUsername: adminUsernameEl.value.trim() || undefined,
        adminPassword: adminPasswordEl.value || undefined,
        userUsername: userUsernameEl.value.trim() || undefined,
        userPassword: userPasswordEl.value || undefined,
      },
    };
  }

  function applyConfigToForm(cfg) {
    clearBanner();
    systemNameEl.value = cfg.systemName || '';
    systemIdEl.value = cfg.systemId || '';
    systemIdEditedManually = Boolean(cfg.systemId);
    baseUrlEl.value = cfg.baseUrl || '';
    allowedHostsEl.value = Array.isArray(cfg.allowedHosts) ? cfg.allowedHosts.join('\n') : '';
    allowedHostsEditedManually = allowedHostsEl.value.trim().length > 0;
    routesEl.value = Array.isArray(cfg.routes) ? cfg.routes.join('\n') : '/';
    excludeRoutesEl.value = Array.isArray(cfg.excludeRoutes) ? cfg.excludeRoutes.join('\n') : '';

    const botsCfg = cfg.bots || {};
    botSmokeEl.checked = botsCfg.smoke?.enabled !== false;
    botChaosEl.checked = botsCfg.chaos?.enabled !== false;
    botSecurityEl.checked = botsCfg.security?.enabled !== false;
    botStressEl.checked = botsCfg.stress?.enabled !== false;
    stressFieldsEl.hidden = !botStressEl.checked;
    stressVirtualUsersEl.value = String(botsCfg.stress?.virtualUsers ?? 8);
    stressDurationSecondsEl.value = String(botsCfg.stress?.durationSeconds ?? 6);
    botZapEl.checked = botsCfg.security?.zap?.enabled === true;

    const prot = Array.isArray(botsCfg.security?.protectedRoutes)
      ? botsCfg.security.protectedRoutes.map((r) => r.path).filter(Boolean)
      : [];
    protectedRoutesEl.value = prot.join('\n');

    const auth = cfg.auth || {};
    authEnabledEl.checked = Boolean(auth.enabled);
    authFieldsEl.hidden = !authEnabledEl.checked;
    loginPathEl.value = auth.loginPath || '/login';
    usernameSelectorEl.value = auth.usernameSelector || 'input[name="email"], input[name="username"]';
    passwordSelectorEl.value = auth.passwordSelector || 'input[type="password"]';
    submitSelectorEl.value = auth.submitSelector || 'button[type="submit"], input[type="submit"]';
    successUrlIncludesEl.value = auth.successUrlIncludes || '';
    adminUsernameEl.value = auth.adminUsername || '';
    adminPasswordEl.value = '';
    userUsernameEl.value = auth.userUsername || '';
    userPasswordEl.value = '';
  }

  async function loadConfigs() {
    try {
      const res = await fetch('/api/configs');
      loadedConfigs = await res.json();
      while (savedConfigsEl.options.length > 1) {
        savedConfigsEl.remove(1);
      }
      for (const cfg of loadedConfigs) {
        const opt = document.createElement('option');
        opt.value = cfg.file;
        opt.textContent = `${cfg.systemName || cfg.systemId} (${cfg.file})`;
        savedConfigsEl.append(opt);
      }
    } catch {
      // ignore initial error
    }
  }

  async function loadReports() {
    try {
      const res = await fetch('/api/reports');
      const items = await res.json();
      reportsTableBodyEl.textContent = '';

      if (!Array.isArray(items) || items.length === 0) {
        reportsEmptyEl.hidden = false;
        reportsTableWrapEl.hidden = true;
        return;
      }

      reportsEmptyEl.hidden = true;
      reportsTableWrapEl.hidden = false;

      for (const item of items.slice(0, 15)) {
        const tr = document.createElement('tr');

        const tdSys = document.createElement('td');
        tdSys.textContent = `${item.systemName || item.systemId} (${item.runId})`;

        const tdStatus = document.createElement('td');
        const scoreSuffix =
          typeof item.summary?.maturityScore === 'number'
            ? ` (${item.summary.maturityScore}/100)`
            : '';
        tdStatus.textContent = `${item.overallStatus || '-'}${scoreSuffix}`;

        const tdTotal = document.createElement('td');
        tdTotal.textContent = String(item.summary?.total ?? 0);

        const tdAction = document.createElement('td');
        tdAction.className = 'actions-cell';
        const link = document.createElement('a');
        link.href = item.reportUrl;
        link.target = '_blank';
        link.rel = 'noopener';
        link.className = 'btn btn-small';
        link.textContent = 'Abrir HTML';

        const pdfLink = document.createElement('a');
        pdfLink.href = String(item.reportUrl || '').replace(/report\.html$/i, 'report.pdf');
        pdfLink.download = `relatorio-${item.systemId || 'sistema'}-${item.runId || 'latest'}.pdf`;
        pdfLink.className = 'btn btn-small';
        pdfLink.textContent = 'PDF';

        tdAction.append(link, pdfLink);

        tr.append(tdSys, tdStatus, tdTotal, tdAction);
        reportsTableBodyEl.append(tr);
      }
    } catch {
      // ignore
    }
  }

  savedConfigsEl.addEventListener('change', () => {
    const selected = loadedConfigs.find((c) => c.file === savedConfigsEl.value);
    if (selected) {
      applyConfigToForm(selected);
    }
  });

  refreshReportsBtn.addEventListener('click', loadReports);

  saveBtn.addEventListener('click', async () => {
    clearBanner();
    if (!form.reportValidity()) return;

    try {
      const res = await fetch('/api/configs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(collectPayload()),
      });
      const data = await res.json();
      if (!res.ok) {
        showBanner('err', data.error || 'Erro ao salvar configuração.');
        return;
      }
      showBanner('ok', `${data.message} (${data.savedFile})`);
      await loadConfigs();
    } catch (err) {
      showBanner('err', err.message || 'Falha de comunicação ao salvar.');
    }
  });

  function setStatusPill(state, text) {
    runStatusBadgeEl.className = `status-pill status-${state}`;
    runStatusBadgeEl.textContent = text;
  }

  function renderSummary(summary, reportUrl) {
    if (!summary) return;
    const scorePart =
      typeof summary.maturityScore === 'number' ? ` · Score ${summary.maturityScore}/100` : '';
    document.getElementById('sumOverall').textContent = `${summary.overallStatus || '-'}${scorePart}`;
    document.getElementById('sumCrit').textContent = String(summary.bySeverity?.CRITICAL ?? 0);
    document.getElementById('sumHigh').textContent = String(summary.bySeverity?.HIGH ?? 0);
    document.getElementById('sumMed').textContent = String(summary.bySeverity?.MEDIUM ?? 0);
    document.getElementById('sumLow').textContent = String(
      (summary.bySeverity?.LOW ?? 0) + (summary.bySeverity?.INFO ?? 0),
    );
    summaryCardsEl.hidden = false;

    if (reportUrl) {
      openReportLinkEl.href = reportUrl;
      if (openReportPdfLinkEl) {
        openReportPdfLinkEl.href = reportUrl.replace(/report\.html$/i, 'report.pdf');
      }
      reportCtaEl.hidden = false;
    }
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearBanner();

    if (!form.reportValidity()) {
      const firstInvalid = form.querySelector(':invalid');
      if (firstInvalid) firstInvalid.focus();
      return;
    }

    const payload = collectPayload();
    if (payload.bots.length === 0) {
      showBanner('err', 'Selecione pelo menos um bot para executar.');
      return;
    }

    runBtn.disabled = true;
    summaryCardsEl.hidden = true;
    reportCtaEl.hidden = true;
    liveLogsEl.textContent = '';
    setStatusPill('running', 'Executando...');

    try {
      const res = await fetch('/api/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = data.error || 'Não foi possível iniciar a execução.';
        setStatusPill('fail', 'Erro');
        liveLogsEl.textContent = `[ERRO ${res.status}] ${msg}`;
        showBanner('err', msg);
        runBtn.disabled = false;
        return;
      }

      const jobId = data.jobId;
      activeJobId = jobId;
      cancelRunBtn.hidden = false;
      cancelRunBtn.disabled = false;
      approvalBox.hidden = true;
      const es = new EventSource(`/api/runs/${encodeURIComponent(jobId)}/stream`);

      es.addEventListener('log', (evt) => {
        const msg = JSON.parse(evt.data);
        liveLogsEl.textContent += `${msg.line}\n`;
        liveLogsEl.scrollTop = liveLogsEl.scrollHeight;
      });

      es.addEventListener('approval_required', (evt) => {
        const req = JSON.parse(evt.data);
        approvalTitleEl.textContent = req.title || `Aprovar etapa (${req.bot})?`;
        approvalDetailsEl.textContent = req.details || '';
        approvalBox.hidden = false;
        setStatusPill('running', 'Aguardando aprovação...');
      });

      es.addEventListener('approval_resolved', () => {
        approvalBox.hidden = true;
        setStatusPill('running', 'Executando...');
      });

      es.addEventListener('done', async (evt) => {
        es.close();
        activeJobId = null;
        cancelRunBtn.hidden = true;
        approvalBox.hidden = true;
        const doneData = JSON.parse(evt.data);
        if (doneData.status === 'completed' || doneData.status === 'cancelled') {
          setStatusPill(
            doneData.status === 'cancelled' ? 'fail' : 'ok',
            doneData.status === 'cancelled' ? 'Cancelado' : 'Concluído',
          );
          if (doneData.summary) {
            renderSummary(doneData.summary, doneData.reportUrl);
          }
          await loadReports();
        } else {
          setStatusPill('fail', 'Falhou');
          showBanner('err', doneData.error || 'Erro durante a execução.');
        }
        runBtn.disabled = false;
      });

      es.onerror = async () => {
        es.close();
        // Fallback polling if SSE disconnects
        const pollRes = await fetch(`/api/runs/${encodeURIComponent(jobId)}`);
        const snap = await pollRes.json();
        liveLogsEl.textContent = (snap.logs || []).join('\n');
        if (snap.status === 'completed' || snap.status === 'cancelled') {
          activeJobId = null;
          cancelRunBtn.hidden = true;
          approvalBox.hidden = true;
          setStatusPill(
            snap.status === 'cancelled' ? 'fail' : 'ok',
            snap.status === 'cancelled' ? 'Cancelado' : 'Concluído',
          );
          if (snap.summary) {
            renderSummary(snap.summary, snap.reportUrl);
          }
          await loadReports();
        } else if (snap.status === 'failed') {
          activeJobId = null;
          cancelRunBtn.hidden = true;
          approvalBox.hidden = true;
          setStatusPill('fail', 'Falhou');
          showBanner('err', snap.error || 'Erro durante a execução.');
        }
        runBtn.disabled = false;
      };
    } catch (err) {
      setStatusPill('fail', 'Erro');
      showBanner('err', err.message || 'Erro de comunicação com o servidor local.');
      runBtn.disabled = false;
    }
  });

  function initMatrixRain() {
    const canvas = document.getElementById('matrixCanvas');
    const toggleBtn = document.getElementById('toggleMatrixBtn');
    if (!canvas || !canvas.getContext) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const chars = '01アイウエオカキクケコサシスセソタチツテト0123456789ABCDEF<>/{}[]#$%*';
    const fontSize = 15;
    const INTERVAL_MS = 45;
    const reduceQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

    let columns = 0;
    let drops = [];
    let rafId = 0;
    let lastDraw = 0;
    let userPaused = reduceQuery.matches;

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      columns = Math.max(1, Math.floor(canvas.width / fontSize));
      drops = Array.from({ length: columns }, () => Math.floor(Math.random() * (canvas.height / fontSize)));
    };

    const drawStep = (isStaticFrame = false) => {
      ctx.fillStyle = isStaticFrame ? 'rgba(2, 10, 6, 0.92)' : 'rgba(2, 10, 6, 0.08)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `${fontSize}px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`;

      for (let i = 0; i < drops.length; i++) {
        const ch = chars[Math.floor(Math.random() * chars.length)];
        const x = i * fontSize;
        const y = drops[i] * fontSize;

        ctx.fillStyle = Math.random() > 0.94 ? '#bbf7d0' : '#00ff66';
        ctx.fillText(ch, x, y);

        if (!isStaticFrame) {
          if (y > canvas.height && Math.random() > 0.975) {
            drops[i] = 0;
          } else {
            drops[i]++;
          }
        }
      }
    };


    const updateButtonLabel = (running) => {
      if (toggleBtn) {
        toggleBtn.textContent = running ? 'Pausar fundo' : 'Ativar fundo';
      }
    };

    const stopLoop = () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const loop = (now) => {
      if (userPaused || reduceQuery.matches || document.hidden) {
        rafId = 0;
        return;
      }
      if (now - lastDraw >= INTERVAL_MS) {
        drawStep(false);
        lastDraw = now;
      }
      rafId = requestAnimationFrame(loop);
    };

    const syncMotionState = () => {
      const shouldRun = !userPaused && !reduceQuery.matches && !document.hidden;
      updateButtonLabel(!userPaused && !reduceQuery.matches);
      if (shouldRun) {
        if (!rafId) rafId = requestAnimationFrame(loop);
      } else {
        stopLoop();
        if (reduceQuery.matches) {
          drawStep(true);
        }
      }
    };

    resize();
    if (reduceQuery.matches) {
      drawStep(true);
      updateButtonLabel(false);
    } else {
      syncMotionState();
    }

    window.addEventListener('resize', () => {
      resize();
      if (reduceQuery.matches || userPaused) {
        drawStep(true);
      }
    });
    document.addEventListener('visibilitychange', syncMotionState);
    reduceQuery.addEventListener('change', syncMotionState);

    if (toggleBtn) {
      toggleBtn.addEventListener('click', () => {
        if (reduceQuery.matches) {
          // Allow explicit user opt-in even when system prefers reduced motion
          userPaused = !userPaused;
          if (!userPaused) {
            updateButtonLabel(true);
            if (!rafId) {
              const manualLoop = (now) => {
                if (userPaused || document.hidden) {
                  rafId = 0;
                  return;
                }
                if (now - lastDraw >= INTERVAL_MS) {
                  drawStep(false);
                  lastDraw = now;
                }
                rafId = requestAnimationFrame(manualLoop);
              };
              rafId = requestAnimationFrame(manualLoop);
            }
          } else {
            stopLoop();
            updateButtonLabel(false);
          }
          return;
        }
        userPaused = !userPaused;
        syncMotionState();
      });
    }
  }

  initMatrixRain();
  loadConfigs();
  loadReports();
})();
