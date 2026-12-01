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
  const reportsEmptyEl = document.getElementById('reportsEmpty');
  const reportsTableWrapEl = document.getElementById('reportsTableWrap');
  const reportsTableBodyEl = document.getElementById('reportsTableBody');
  const refreshReportsBtn = document.getElementById('refreshReportsBtn');

  let loadedConfigs = [];
  let systemIdEditedManually = false;
  let allowedHostsEditedManually = false;
  let lastAutoHost = '';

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
        tdStatus.textContent = item.overallStatus || '-';

        const tdTotal = document.createElement('td');
        tdTotal.textContent = String(item.summary?.total ?? 0);

        const tdAction = document.createElement('td');
        const link = document.createElement('a');
        link.href = item.reportUrl;
        link.target = '_blank';
        link.rel = 'noopener';
        link.className = 'btn btn-small';
        link.textContent = 'Abrir HTML';
        tdAction.append(link);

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
    document.getElementById('sumOverall').textContent = summary.overallStatus || '-';
    document.getElementById('sumCrit').textContent = String(summary.bySeverity?.CRITICAL ?? 0);
    document.getElementById('sumHigh').textContent = String(summary.bySeverity?.HIGH ?? 0);
    document.getElementById('sumMed').textContent = String(summary.bySeverity?.MEDIUM ?? 0);
    document.getElementById('sumLow').textContent = String(
      (summary.bySeverity?.LOW ?? 0) + (summary.bySeverity?.INFO ?? 0),
    );
    summaryCardsEl.hidden = false;

    if (reportUrl) {
      openReportLinkEl.href = reportUrl;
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
      const es = new EventSource(`/api/runs/${encodeURIComponent(jobId)}/stream`);

      es.addEventListener('log', (evt) => {
        const msg = JSON.parse(evt.data);
        liveLogsEl.textContent += `${msg.line}\n`;
        liveLogsEl.scrollTop = liveLogsEl.scrollHeight;
      });

      es.addEventListener('done', async (evt) => {
        es.close();
        const doneData = JSON.parse(evt.data);
        if (doneData.status === 'completed') {
          setStatusPill('ok', 'Concluído');
          renderSummary(doneData.summary, doneData.reportUrl);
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
        if (snap.status === 'completed') {
          setStatusPill('ok', 'Concluído');
          renderSummary(snap.summary, snap.reportUrl);
          await loadReports();
        } else if (snap.status === 'failed') {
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

  loadConfigs();
  loadReports();
})();
