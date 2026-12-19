(() => {
  const CFG = window.SVYAZ_CONFIG || {};
  const SUPABASE_URL = (CFG.SUPABASE_URL || "").trim().replace(/\/+$/, "");
  const SUPABASE_KEY = (CFG.SUPABASE_ANON_KEY || "").trim();
  const USE_SUPABASE = Boolean(SUPABASE_URL && SUPABASE_KEY);
  const AUTH_SALT = "|svyazdlc-auth-v1";
  const SESSION_KEY = "svyazdlc_web_session";
  const LOCAL_USERS_KEY = "svyazdlc_web_local_users";
  const RESERVED_WORDS = new Set([
    "admin", "adm", "administrator", "sysadmin",
    "beta", "elita", "elite", "vip", "premium", "mvp",
    "youtube", "yt", "media",
    "mod", "moder", "moderator",
    "owner", "dev", "developer", "coder",
    "staff", "helper", "support",
    "founder", "creator", "boss",
    "system", "root", "console",
    "svyaz", "svyazdlc", "cwyaz", "cwyazdlc"
  ]);
  const RESERVED_PREFIXES = [
    "admin", "moder", "owner", "staff",
    "elita", "elite", "beta", "youtube",
    "helper", "support", "founder", "creator",
    "sysadmin", "svyazdlc", "cwyazdlc"
  ];

  function isReservedLogin(login) {
    const lower = String(login || "").trim().toLowerCase();
    if (!lower) return false;
    const tokens = lower.split(/[^a-z]+/);
    for (const tok of tokens) {
      if (tok && RESERVED_WORDS.has(tok)) return true;
    }
    const letters = lower.replace(/[^a-z]/g, "");
    if (RESERVED_WORDS.has(letters)) return true;
    for (const p of RESERVED_PREFIXES) {
      if (letters.startsWith(p)) return true;
    }
    return false;
  }

  const $ = (id) => document.getElementById(id);

  // Pure-JS SHA-256 fallback (for non-secure file:// origins where crypto.subtle may be absent)
  function sha256Fallback(str) {
    const utf8 = unescape(encodeURIComponent(str));
    const rightRotate = (v, n) => (v >>> n) | (v << (32 - n));
    const maxWord = Math.pow(2, 32);
    const words = [];
    const bitLen = utf8.length * 8;
    const hash = [];
    const k = [];
    let primeCounter = 0;
    const isComposite = {};
    for (let cand = 2; primeCounter < 64; cand++) {
      if (!isComposite[cand]) {
        for (let i = 0; i < 313; i += cand) isComposite[i] = cand;
        hash[primeCounter] = (Math.pow(cand, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(cand, 1 / 3) * maxWord) | 0;
      }
    }
    let s = utf8 + "\x80";
    while ((s.length % 64) - 56) s += "\x00";
    for (let i = 0; i < s.length; i++) {
      const j = s.charCodeAt(i);
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (bitLen / maxWord) | 0;
    words[words.length] = bitLen;
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = hash.slice(0);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = hash[0], e = hash[4];
        const t1 =
          hash[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & hash[5]) ^ (~e & hash[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const t2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash.unshift((t1 + t2) | 0);
        hash[4] = (hash[4] + t1) | 0;
        hash.pop();
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    let out = "";
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j >= 0; j--) {
        const b = (hash[i] >> (j * 8)) & 255;
        out += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return out.toUpperCase();
  }

  async function computePasswordHash(login, password) {
    const payload = `${String(login || "").trim().toLowerCase()}:${password || ""}${AUTH_SALT}`;
    if (window.crypto && window.crypto.subtle) {
      try {
        const enc = new TextEncoder().encode(payload);
        const buf = await window.crypto.subtle.digest("SHA-256", enc);
        return Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("")
          .toUpperCase();
      } catch (_) {}
    }
    return sha256Fallback(payload);
  }

  async function supabaseRpc(fn, body = {}) {
    const resp = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fn}`, {
      method: "POST",
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${SUPABASE_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => "");
      throw new Error(txt || `HTTP ${resp.status}`);
    }
    return resp.json();
  }

  let fallbackDb = { whitelist: false, requireLogin: true, users: {} };
  let currentSession = null;
  let adminUsersCache = [];
  let authMode = "login";

  function getLocalRegisteredUsers() {
    try {
      return JSON.parse(localStorage.getItem(LOCAL_USERS_KEY) || "[]");
    } catch (_) {
      return [];
    }
  }

  function saveLocalRegisteredUsers(arr) {
    try {
      localStorage.setItem(LOCAL_USERS_KEY, JSON.stringify(arr));
    } catch (_) {}
  }

  function getStoredSession() {
    try {
      const raw = localStorage.getItem(SESSION_KEY) || sessionStorage.getItem(SESSION_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }

  function saveSession(session, remember) {
    currentSession = session;
    localStorage.removeItem(SESSION_KEY);
    sessionStorage.removeItem(SESSION_KEY);
    if (session) {
      const str = JSON.stringify(session);
      if (remember) localStorage.setItem(SESSION_KEY, str);
      else sessionStorage.setItem(SESSION_KEY, str);
    }
    updateNavUi();
  }

  async function loadFallbackDatabase() {
    const urls = [
      `${CFG.GITHUB_UIDS_URL || ""}?_=${Date.now()}`,
      `uids.json?_=${Date.now()}`,
    ];
    for (const u of urls) {
      if (!u || u.startsWith("?")) continue;
      try {
        const res = await fetch(u, { cache: "no-store" });
        if (res.ok) {
          const data = await res.json();
          if (data && data.users) {
            fallbackDb = data;
            return;
          }
        }
      } catch (_) {}
    }
  }

  async function refreshStats() {
    const statUsers = $("statUsers");
    const statModeSub = $("statModeSub");
    const profSource = $("profSource");
    const authDbHint = $("authDbHint");

    if (USE_SUPABASE) {
      if (statModeSub) statModeSub.textContent = "Supabase Online";
      if (profSource) profSource.textContent = "Supabase Online";
      if (authDbHint) authDbHint.textContent = "Общая онлайн-база с лаунчером";
      try {
        const st = await supabaseRpc("svyaz_public_stats");
        if (st && typeof st.totalUsers === "number" && statUsers) {
          statUsers.textContent = String(st.totalUsers);
        }
      } catch (_) {}
    } else {
      if (statModeSub) statModeSub.textContent = "GitHub + локально";
      if (profSource) profSource.textContent = "GitHub + локально";
      if (authDbHint) authDbHint.textContent = "Режим GitHub + локально (подключи Supabase для общей базы)";
      await loadFallbackDatabase();
      const count = Object.keys(fallbackDb.users || {}).length + getLocalRegisteredUsers().length;
      if (statUsers) statUsers.textContent = String(Math.max(1, count));
    }
  }

  const dlUrl = CFG.DOWNLOAD_URL || "download/SvyazDlc.exe";

  function updateDownloadUi() {
    const canDownload = Boolean(currentSession && !currentSession.banned);
    ["btnHeroDownload", "btnCardDownload", "btnCabDownload"].forEach((id) => {
      const el = $(id);
      if (!el) return;
      if (canDownload) {
        el.href = dlUrl;
        el.setAttribute("download", "SvyazDlc.exe");
        el.classList.remove("is-locked");
      } else {
        el.href = "#auth";
        el.removeAttribute("download");
        el.classList.add("is-locked");
      }
    });
    const cardSpan = $("btnCardDownload") ? $("btnCardDownload").querySelector("span") : null;
    if (cardSpan) {
      cardSpan.textContent = canDownload ? "Скачать для Windows" : "Создать аккаунт и скачать";
    }
    const note = $("downloadLockNote");
    if (note) {
      if (!currentSession) {
        note.textContent = "Чтобы скачать лаунчер, сначала создай аккаунт или войди";
        note.className = "download-lock-note";
      } else if (currentSession.banned) {
        note.textContent = "Аккаунт заблокирован — скачивание недоступно";
        note.className = "download-lock-note error";
      } else {
        note.textContent = `Скачивание открыто для ${currentSession.login} · UID #${currentSession.uid}`;
        note.className = "download-lock-note unlocked";
      }
    }
  }

  function updateNavUi() {
    const btnNav = $("btnNavAuth");
    const btnHero = $("btnHeroAuth");
    if (currentSession) {
      btnNav.textContent = `${currentSession.login} · UID ${currentSession.uid}`;
      btnHero.textContent = "Личный кабинет";
    } else {
      btnNav.textContent = "Войти";
      btnHero.textContent = "Создать аккаунт";
    }
    updateDownloadUi();
  }

  function setAuthMode(mode) {
    authMode = mode;
    const bar = $("authTabs");
    const isReg = mode === "register";
    bar.classList.toggle("right", isReg);
    bar.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === mode);
    });
    $("confirmField").classList.toggle("show", isReg);
    $("authTitle").textContent = isReg ? "Регистрация" : "Вход в СвязьDlc";
    $("btnAuthSubmit").textContent = isReg ? "Зарегистрироваться" : "Войти";
    $("authMsg").textContent = "";
    $("authMsg").className = "form-msg";
  }

  function openModal(id) {
    $(id).classList.add("open");
    $(id).setAttribute("aria-hidden", "false");
  }

  function closeModal(id) {
    $(id).classList.remove("open");
    $(id).setAttribute("aria-hidden", "true");
  }

  function openAuth(mode = "login") {
    setAuthMode(mode);
    openModal("authModal");
    setTimeout(() => $("authLogin").focus(), 100);
  }

  function formatDateRu(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return "—";
      return d.toLocaleDateString("ru-RU");
    } catch (_) {
      return "—";
    }
  }

  function openCabinet() {
    if (!currentSession) return openAuth("login");
    $("cabLogin").textContent = currentSession.login;
    const roleStr = currentSession.role || "DEFAULT";
    const roleEl = $("cabRole");
    roleEl.textContent = roleStr;
    roleEl.className = `role-badge ${roleStr}`;
    $("cabUidMeta").textContent = `UID #${currentSession.uid} · ${roleStr}`;
    $("profUid").textContent = `#${currentSession.uid}`;
    if ($("profRole")) $("profRole").textContent = roleStr;
    $("profStatus").textContent = currentSession.banned ? "Заблокирован" : "Активен";
    $("profStatus").style.color = currentSession.banned ? "var(--red)" : "var(--green)";
    const rawHwid = (currentSession.hwid || "").trim();
    $("profHwid").textContent = (!rawHwid || rawHwid === "*") ? "Не привязан" : rawHwid;
    if ($("profCreated")) $("profCreated").textContent = formatDateRu(currentSession.created_at);
    $("cabMsg").textContent = "";
    if ($("secMsg")) $("secMsg").textContent = "";

    const isAdmin = currentSession.role === "ADMIN";
    $("cabAdminTabBtn").style.display = isAdmin ? "" : "none";
    setCabinetTab("profile");
    updateDownloadUi();
    $("top").style.display = "none";
    $("cabinetPage").classList.add("open");
    $("cabinetPage").setAttribute("aria-hidden", "false");
    const nc = $("navCabinet");
    if (nc) nc.classList.add("active");
    if (location.hash !== "#cabinet") {
      try { history.replaceState(null, "", "#cabinet"); } catch (_) {}
    }
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function closeCabinet() {
    const page = $("cabinetPage");
    if (page) {
      page.classList.remove("open");
      page.setAttribute("aria-hidden", "true");
    }
    const nc = $("navCabinet");
    if (nc) nc.classList.remove("active");
    const top = $("top");
    if (top) top.style.display = "";
    if (location.hash === "#cabinet") {
      try { history.replaceState(null, "", location.pathname + location.search); } catch (_) {}
    }
  }

  function setCabinetTab(tab) {
    const bar = $("cabTabs");
    bar.querySelectorAll(".cab-nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    $("paneProfile").classList.toggle("active", tab === "profile");
    const secPane = $("paneSecurity");
    if (secPane) secPane.classList.toggle("active", tab === "security");
    $("paneAdmin").classList.toggle("active", tab === "admin");

    if (tab === "admin") {
      if (USE_SUPABASE) {
        $("adminSupabaseView").style.display = "block";
        $("adminJsonView").style.display = "none";
        loadAdminUsers();
      } else {
        $("adminSupabaseView").style.display = "none";
        $("adminJsonView").style.display = "block";
      }
    }
  }

  async function handlePasswordChange(e) {
    e.preventDefault();
    if (!currentSession) return openAuth("login");
    const oldPass = $("secOldPass").value;
    const newPass = $("secNewPass").value;
    const confirmPass = $("secConfirmPass").value;
    const msg = $("secMsg");
    const btn = $("btnChangePass");
    msg.className = "form-msg error";

    if (!oldPass) {
      msg.textContent = "Введи текущий пароль";
      return;
    }
    if (newPass.length < 4) {
      msg.textContent = "Новый пароль: минимум 4 символа";
      return;
    }
    if (newPass !== confirmPass) {
      msg.textContent = "Новые пароли не совпадают";
      return;
    }

    btn.disabled = true;
    msg.className = "form-msg";
    msg.textContent = "Сохранение…";
    try {
      const oldHash = await computePasswordHash(currentSession.login, oldPass);
      const newHash = await computePasswordHash(currentSession.login, newPass);
      const remembered = Boolean(localStorage.getItem(SESSION_KEY));

      if (USE_SUPABASE) {
        const res = await supabaseRpc("svyaz_change_password", {
          p_login: currentSession.login,
          p_old_hash: oldHash,
          p_new_hash: newHash,
        });
        if (!res || !res.ok) {
          msg.className = "form-msg error";
          msg.textContent = (res && res.error) || "Не удалось сменить пароль";
          return;
        }
        saveSession({ ...currentSession, hash: newHash }, remembered);
        $("secOldPass").value = "";
        $("secNewPass").value = "";
        $("secConfirmPass").value = "";
        msg.className = "form-msg";
        msg.textContent = "Пароль успешно обновлён";
        return;
      }

      const localArr = getLocalRegisteredUsers();
      const idx = localArr.findIndex((u) => (u.login || "").toLowerCase() === currentSession.login.toLowerCase());
      if (idx === -1 || (localArr[idx].passwordHash || "").toUpperCase() !== oldHash) {
        msg.className = "form-msg error";
        msg.textContent = "Неверный текущий пароль";
        return;
      }
      localArr[idx].passwordHash = newHash;
      saveLocalRegisteredUsers(localArr);
      saveSession({ ...currentSession, hash: newHash }, remembered);
      $("secOldPass").value = "";
      $("secNewPass").value = "";
      $("secConfirmPass").value = "";
      msg.className = "form-msg";
      msg.textContent = "Пароль успешно обновлён";
    } catch (err) {
      msg.className = "form-msg error";
      msg.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    const login = $("authLogin").value.trim();
    const password = $("authPassword").value;
    const confirm = $("authConfirm").value;
    const remember = $("authRemember").checked;
    const msg = $("authMsg");
    const submit = $("btnAuthSubmit");

    msg.className = "form-msg error";
    if (!/^[A-Za-z0-9_]{3,20}$/.test(login)) {
      msg.textContent = "Логин: 3–20 символов (A-Z, 0-9, _)";
      return;
    }
    if (authMode === "register" && isReservedLogin(login)) {
      msg.textContent = "Приписки (ADMIN, BETA, ELITA и т.д.) может создавать только админ";
      return;
    }
    if (password.length < 4) {
      msg.textContent = "Пароль: минимум 4 символа";
      return;
    }
    if (authMode === "register" && password !== confirm) {
      msg.textContent = "Пароли не совпадают";
      return;
    }

    submit.disabled = true;
    msg.className = "form-msg";
    msg.textContent = "Проверка…";

    try {
      const hash = await computePasswordHash(login, password);

      if (USE_SUPABASE) {
        const res = await supabaseRpc(
          authMode === "register" ? "svyaz_register" : "svyaz_login",
          { p_login: login, p_password_hash: hash, p_hwid: "*" }
        );
        if (!res || !res.ok) {
          msg.className = "form-msg error";
          msg.textContent = (res && res.error) || "Ошибка авторизации";
          return;
        }
        saveSession(
          { uid: res.uid, login: res.login, role: res.role, hwid: res.hwid || "*", banned: res.banned, created_at: res.created_at || new Date().toISOString(), hash },
          remember
        );
        closeModal("authModal");
        $("authPassword").value = "";
        $("authConfirm").value = "";
        refreshStats();
        openCabinet();
        return;
      }

      // Fallback: GitHub uids.json + localStorage
      if (!Object.keys(fallbackDb.users || {}).length) {
        await loadFallbackDatabase();
      }
      const remoteEntries = Object.entries(fallbackDb.users || {});
      const localArr = getLocalRegisteredUsers();

      if (authMode === "register") {
        if (fallbackDb.whitelist) {
          msg.className = "form-msg error";
          msg.textContent = "Регистрация закрыта (Whitelist)";
          return;
        }
        const existsRemote = remoteEntries.some(([, u]) => (u.login || "").toLowerCase() === login.toLowerCase());
        const existsLocal = localArr.some((u) => (u.login || "").toLowerCase() === login.toLowerCase());
        if (existsRemote || existsLocal) {
          msg.className = "form-msg error";
          msg.textContent = "Этот логин уже занят";
          return;
        }
        const nextUid = Math.max(
          1,
          ...remoteEntries.map(([, u]) => Number(u.uid) || 0),
          ...localArr.map((u) => Number(u.uid) || 0)
        ) + 1;
        const created = { uid: nextUid, login, passwordHash: hash, hwid: "*", role: "DEFAULT", banned: false, created_at: new Date().toISOString() };
        localArr.push(created);
        saveLocalRegisteredUsers(localArr);
        saveSession({ uid: created.uid, login: created.login, role: created.role, hwid: "*", banned: false, created_at: created.created_at, hash }, remember);
        closeModal("authModal");
        $("authPassword").value = "";
        $("authConfirm").value = "";
        refreshStats();
        openCabinet();
        return;
      }

      // Login fallback
      let found = null;
      for (const [k, u] of remoteEntries) {
        if ((u.login || "").toLowerCase() === login.toLowerCase()) {
          found = { ...u, hwid: u.hwid || k };
          break;
        }
      }
      if (!found) {
        found = localArr.find((u) => (u.login || "").toLowerCase() === login.toLowerCase());
      }
      if (!found || (found.passwordHash || "").toUpperCase() !== hash) {
        msg.className = "form-msg error";
        msg.textContent = "Неверный логин или пароль";
        return;
      }
      if (found.banned) {
        msg.className = "form-msg error";
        msg.textContent = "Аккаунт заблокирован";
        return;
      }
      saveSession(
        { uid: found.uid, login: found.login, role: found.role || "DEFAULT", hwid: found.hwid || "*", banned: false, created_at: found.created_at || "", hash },
        remember
      );
      closeModal("authModal");
      $("authPassword").value = "";
      openCabinet();
    } catch (err) {
      msg.className = "form-msg error";
      msg.textContent = `Ошибка сети: ${err.message}`;
    } finally {
      submit.disabled = false;
    }
  }

  async function loadAdminUsers() {
    const adminMsg = $("adminMsg");
    adminMsg.className = "form-msg";
    adminMsg.textContent = "Загрузка списка…";
    try {
      const res = await supabaseRpc("svyaz_admin_list", {
        p_admin_login: currentSession.login,
        p_admin_hash: currentSession.hash,
      });
      if (!res || !res.ok) {
        adminMsg.className = "form-msg error";
        adminMsg.textContent = (res && res.error) || "Ошибка загрузки";
        return;
      }
      adminUsersCache = res.users || [];
      $("adminWhitelist").checked = Boolean(res.settings && res.settings.whitelist);
      renderAdminTable();
      adminMsg.textContent = `Всего аккаунтов: ${adminUsersCache.length}`;
    } catch (err) {
      adminMsg.className = "form-msg error";
      adminMsg.textContent = err.message;
    }
  }

  function renderAdminTable() {
    const q = $("adminSearch").value.trim().toLowerCase();
    const tbody = $("adminUsersBody");
    tbody.innerHTML = "";
    const filtered = adminUsersCache.filter(
      (u) =>
        !q ||
        String(u.uid).includes(q) ||
        (u.login || "").toLowerCase().includes(q) ||
        (u.hwid || "").toLowerCase().includes(q)
    );
    for (const u of filtered) {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>#${u.uid}</strong></td>
        <td>${u.login}</td>
        <td>
          <select data-uid="${u.uid}" class="role-sel">
            ${["DEFAULT", "BETA", "ELITA", "YOUTUBE", "ADMIN"]
              .map((r) => `<option value="${r}" ${u.role === r ? "selected" : ""}>${r}</option>`)
              .join("")}
          </select>
        </td>
        <td class="mono">${u.hwid || "*"}</td>
        <td>
          <button class="admin-btn-xs ban" data-act="ban" data-uid="${u.uid}" data-banned="${u.banned ? "1" : "0"}">${u.banned ? "Разбан" : "Бан"}</button>
          <button class="admin-btn-xs" data-act="reset" data-uid="${u.uid}">Сброс HWID</button>
        </td>
      `;
      tbody.appendChild(tr);
    }

    tbody.querySelectorAll(".role-sel").forEach((sel) => {
      sel.addEventListener("change", () =>
        adminUpdate(Number(sel.dataset.uid), { p_role: sel.value })
      );
    });
    tbody.querySelectorAll(".admin-btn-xs").forEach((btn) => {
      btn.addEventListener("click", () => {
        const uid = Number(btn.dataset.uid);
        if (btn.dataset.act === "ban") {
          adminUpdate(uid, { p_banned: btn.dataset.banned !== "1" });
        } else {
          adminUpdate(uid, { p_reset_hwid: true });
        }
      });
    });
  }

  async function adminUpdate(targetUid, patch) {
    try {
      await supabaseRpc("svyaz_admin_update", {
        p_admin_login: currentSession.login,
        p_admin_hash: currentSession.hash,
        p_target_uid: targetUid,
        ...patch,
      });
      await loadAdminUsers();
    } catch (err) {
      $("adminMsg").className = "form-msg error";
      $("adminMsg").textContent = err.message;
    }
  }

  async function adminCreateUser() {
    const adminMsg = $("adminMsg");
    const login = $("admCreateLogin").value.trim();
    const pass = $("admCreatePass").value;
    const role = $("admCreateRole").value || "DEFAULT";
    const hwid = ($("admCreateHwid").value.trim() || "*").toUpperCase();
    adminMsg.className = "form-msg error";
    if (!/^[A-Za-z0-9_]{3,20}$/.test(login)) {
      adminMsg.textContent = "Логин: 3–20 символов (A-Z, 0-9, _)";
      return;
    }
    if (pass.length < 4) {
      adminMsg.textContent = "Пароль: минимум 4 символа";
      return;
    }
    const btn = $("btnAdminCreate");
    btn.disabled = true;
    adminMsg.className = "form-msg";
    adminMsg.textContent = "Создание аккаунта…";
    try {
      const hash = await computePasswordHash(login, pass);
      const res = await supabaseRpc("svyaz_admin_create", {
        p_admin_login: currentSession.login,
        p_admin_hash: currentSession.hash,
        p_login: login,
        p_password_hash: hash,
        p_role: role,
        p_hwid: hwid,
      });
      if (!res || !res.ok) {
        adminMsg.className = "form-msg error";
        adminMsg.textContent = (res && res.error) || "Не удалось создать аккаунт";
        return;
      }
      $("admCreateLogin").value = "";
      $("admCreatePass").value = "";
      $("admCreateHwid").value = "";
      await loadAdminUsers();
      refreshStats();
      adminMsg.className = "form-msg";
      adminMsg.textContent = `Создан аккаунт ${res.login} (UID #${res.uid}, ${res.role})`;
    } catch (err) {
      adminMsg.className = "form-msg error";
      adminMsg.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  }

  // Wire UI Events
  ["btnHeroDownload", "btnCardDownload", "btnCabDownload"].forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener("click", (e) => {
      if (!currentSession) {
        e.preventDefault();
        openAuth("register");
        $("authMsg").className = "form-msg error";
        $("authMsg").textContent = "Создай аккаунт или войди, чтобы скачать лаунчер";
        return;
      }
      if (currentSession.banned) {
        e.preventDefault();
        $("cabMsg").className = "form-msg error";
        $("cabMsg").textContent = "Аккаунт заблокирован — скачивание недоступно";
      }
    });
  });
  const relBtn = $("btnReleases");
  if (relBtn && CFG.RELEASES_URL) relBtn.href = CFG.RELEASES_URL;
  if (CFG.TELEGRAM_URL) {
    ["navTelegram", "btnCardTelegram", "footerTelegram"].forEach((id) => {
      const el = $(id);
      if (el) el.href = CFG.TELEGRAM_URL;
    });
  }
  if (CFG.VERSION) $("navVersion").textContent = CFG.VERSION;

  // Theme Preview Switcher
  document.querySelectorAll(".thumb-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const theme = btn.dataset.theme;
      document.querySelectorAll(".thumb-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".theme-layer").forEach((img) => {
        img.classList.toggle("active", img.dataset.theme === theme);
      });
      $("themeCaption").textContent = btn.dataset.title || "";
      $("heroBgImg").src = `assets/bg_${theme}.jpg`;
    });
  });

  $("btnNavAuth").addEventListener("click", () => (currentSession ? openCabinet() : openAuth("login")));
  $("btnHeroAuth").addEventListener("click", () => (currentSession ? openCabinet() : openAuth("register")));
  $("btnCloseAuth").addEventListener("click", () => closeModal("authModal"));
  $("authModal").addEventListener("click", (e) => {
    if (e.target.id === "authModal") closeModal("authModal");
  });

  const btnCabHome = $("btnCabHome");
  if (btnCabHome) btnCabHome.addEventListener("click", closeCabinet);
  const brandLink = document.querySelector(".brand");
  if (brandLink) brandLink.addEventListener("click", closeCabinet);
  document.querySelectorAll('.nav-links a[href^="#"]').forEach((a) => {
    if (a.id === "navCabinet") return;
    a.addEventListener("click", closeCabinet);
  });
  const navCab = $("navCabinet");
  if (navCab) {
    navCab.addEventListener("click", (e) => {
      e.preventDefault();
      if (currentSession) openCabinet();
      else openAuth("login");
    });
  }

  $("authTabs").querySelectorAll(".tab-btn").forEach((b) => {
    b.addEventListener("click", () => setAuthMode(b.dataset.mode));
  });
  $("cabTabs").querySelectorAll(".cab-nav-btn").forEach((b) => {
    b.addEventListener("click", () => setCabinetTab(b.dataset.tab));
  });

  $("authForm").addEventListener("submit", handleAuthSubmit);
  const passForm = $("passChangeForm");
  if (passForm) passForm.addEventListener("submit", handlePasswordChange);

  $("btnLogout").addEventListener("click", () => {
    saveSession(null, false);
    $("authLogin").value = "";
    $("authPassword").value = "";
    $("authConfirm").value = "";
    closeCabinet();
  });

  $("btnCopyProfile").addEventListener("click", () => {
    if (!currentSession) return;
    const text = `СвязьDlc | ${currentSession.login} | UID ${currentSession.uid} | ${currentSession.role} | HWID ${currentSession.hwid}`;
    navigator.clipboard?.writeText(text).catch(() => {});
    $("cabMsg").textContent = "Профиль скопирован в буфер обмена";
  });

  $("adminSearch").addEventListener("input", renderAdminTable);
  $("btnAdminRefresh").addEventListener("click", loadAdminUsers);
  $("btnAdminCreate").addEventListener("click", adminCreateUser);
  $("adminWhitelist").addEventListener("change", async (e) => {
    try {
      await supabaseRpc("svyaz_admin_settings", {
        p_admin_login: currentSession.login,
        p_admin_hash: currentSession.hash,
        p_whitelist: e.target.checked,
        p_require_login: true,
      });
      $("adminMsg").textContent = e.target.checked ? "Whitelist включён" : "Whitelist выключен";
    } catch (err) {
      $("adminMsg").className = "form-msg error";
      $("adminMsg").textContent = err.message;
    }
  });

  $("btnGenUser").addEventListener("click", async () => {
    const uid = Number($("genUid").value) || 2;
    const login = $("genLogin").value.trim() || "NewUser";
    const pass = $("genPass").value || "1234";
    const hwid = ($("genHwid").value.trim() || "*").toUpperCase();
    const role = $("genRole").value;
    const hash = await computePasswordHash(login, pass);
    const key = hwid === "*" ? login : hwid;
    const snippet = JSON.stringify(
      { [key]: { uid, login, passwordHash: hash, hwid, role, banned: false } },
      null,
      2
    );
    $("genOutput").textContent = snippet;
    navigator.clipboard?.writeText(snippet).catch(() => {});
    $("adminMsg").textContent = "JSON сгенерирован и скопирован в буфер обмена";
  });

  // Hash routing for #cabinet
  window.addEventListener("hashchange", () => {
    if (location.hash === "#cabinet") {
      if (currentSession) openCabinet();
      else openAuth("login");
    } else if ($("cabinetPage") && $("cabinetPage").classList.contains("open")) {
      closeCabinet();
    }
  });

  // Init
  currentSession = getStoredSession();
  updateNavUi();
  refreshStats();
  if (location.hash === "#cabinet") {
    if (currentSession) openCabinet();
    else openAuth("login");
  }
})();
