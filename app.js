(() => {
  "use strict";

  const DEFAULT_STEPS = [
    {
      id: "enable_apis",
      label: "Enable Required Google Cloud APIs",
      status: "pending",
      detail: "iam, orgpolicy, serviceusage, aiplatform, cloudresourcemanager"
    },
    {
      id: "org_policies",
      label: "Override Organization Policy Constraints",
      status: "pending",
      detail: "Filters: apikey & DisableServiceAccountKeyCreation (disable enforcement)"
    },
    {
      id: "service_account",
      label: "Create or Reuse Service Account",
      status: "pending",
      detail: "Target service account in selected GCP project"
    },
    {
      id: "iam_roles",
      label: "Grant Required IAM Roles",
      status: "pending",
      detail: "Service Usage Consumer, Service Account User, Agent Platform Administrator"
    },
    {
      id: "create_key",
      label: "Generate & Download JSON Key",
      status: "pending",
      detail: "Creates RSA-2048 private key and triggers automatic browser download"
    }
  ];

  function getDefaultRedirectUri() {
    const origin =
      window.location && window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : "http://localhost:8765";
    return `${origin}/auth/callback`;
  }

  const state = {
    config: {
      configured: false,
      auth_mode: "unconfigured",
      demo_enabled: true,
      invite_required: false,
      unlocked: true,
      client_id: "",
      redirect_uri: getDefaultRedirectUri(),
      has_client_secret: false,
      default_sa_prefix: "auto-key",
      firebase: {
        apiKey: "",
        authDomain: "",
        projectId: "",
        appId: ""
      }
    },
    firebaseSdkLoaded: false,
    auth: {
      authenticated: false,
      demo_mode: false,
      user: null
    },
    organizations: [],
    projects: [],
    selectedOrgId: "",
    selectedProjectId: "",
    saIdTouched: false,
    autoProvision: false,
    isProvisioning: false,
    currentJobId: null,
    pollTimer: null,
    pollCount: 0,
    elapsedTimer: null,
    jobStartTime: null,
    trafficCountdownTimer: null,
    downloadedJobIds: new Set(),
    downloadedKeyBlob: null,
    downloadedKeyFilename: null,
    downloadedKeyJobId: null,
    prevStepSnapshots: new Map(),
    lastJobData: null,
    autoTriggeredInitial: false
  };

  const els = {};

  function $(id) {
    return document.getElementById(id);
  }

  function cacheElements() {
    const ids = [
      "healthStatusBadge",
      "healthStatusText",
      "configStatusBadge",
      "configStatusText",
      "openOAuthSetupBtn",
      "userAccountMenu",
      "userAvatar",
      "userName",
      "userEmail",
      "demoModeBadge",
      "logoutBtn",
      "trafficBanner",
      "trafficBannerTitle",
      "trafficBannerMessage",
      "trafficCountdownPill",
      "globalBanner",
      "globalBannerBox",
      "globalBannerTitle",
      "globalBannerMessage",
      "closeGlobalBannerBtn",
      "authLandingSection",
      "authorizeCtaBtn",
      "tryDemoBtn",
      "landingOAuthHint",
      "landingPrivacyBadge",
      "workspaceSection",
      "demoBanner",
      "switchToRealOAuthBtn",
      "refreshResourcesBtn",
      "autoProvisionToggle",
      "autoModeStatePill",
      "resourcesLoadingState",
      "resourcesErrorBanner",
      "resourcesErrorText",
      "retryResourcesBtn",
      "orgSelect",
      "projectSelect",
      "projectCountBadge",
      "projectQuickList",
      "saIdInput",
      "saIdValidationMsg",
      "saDisplayNameInput",
      "optDisableOrgPolicies",
      "optGrantRoles",
      "optCreateKey",
      "startProvisionBtn",
      "pipelineSubtitle",
      "jobStatusPill",
      "jobWarningBanner",
      "jobWarningText",
      "jobErrorBanner",
      "jobErrorText",
      "retryProvisionBtn",
      "keyReadyBanner",
      "keyReadyTitle",
      "keyReadySubtitle",
      "downloadAgainBtn",
      "workspacePrivacyNote",
      "pipelineStepsList",
      "summaryCard",
      "summaryDetails",
      "copySummaryBtn",
      "copySummaryBtnText",
      "executionLog",
      "jobElapsedText",
      "oauthModalOverlay",
      "closeOAuthModalBtn",
      "cancelOAuthModalBtn",
      "modalBanner",
      "modalBannerTitle",
      "modalBannerText",
      "oauthConfigForm",
      "cfgFirebaseApiKey",
      "cfgFirebaseAuthDomain",
      "cfgFirebaseProjectId",
      "cfgFirebaseAppId",
      "cfgClientId",
      "cfgClientSecret",
      "secretSavedHint",
      "toggleSecretVisBtn",
      "cfgRedirectUri",
      "cfgSaPrefix",
      "redirectPreviewValue",
      "copyRedirectUriBtn",
      "modalDemoBtn",
      "saveConfigBtn",
      "brandModalOverlay",
      "closeBrandModalBtn",
      "brandModalTag",
      "brandModalTitle",
      "brandModalSubtitle",
      "brandDownloadFileRow",
      "brandDownloadFileName",
      "brandContinueBtn",
      "brandRedownloadBtn"
    ];
    for (const id of ids) {
      els[id] = $(id);
    }
  }

  /* ---------------- Traffic Resilience & HTTP Helper ---------------- */
  function parseRetryAfterSeconds(response, payload) {
    let raw = null;
    if (payload && payload.retry_after != null) {
      raw = Number(payload.retry_after);
    } else if (response && response.headers) {
      const hdr = response.headers.get("Retry-After");
      if (hdr != null) raw = Number(hdr);
    }
    if (!Number.isFinite(raw) || raw <= 0) return 3;
    return Math.min(60, Math.max(1, Math.ceil(raw)));
  }

  function clearTrafficCountdownTimer() {
    if (state.trafficCountdownTimer) {
      clearInterval(state.trafficCountdownTimer);
      state.trafficCountdownTimer = null;
    }
  }

  function showTrafficBanner(seconds, statusCode = 429) {
    clearTrafficCountdownTimer();
    let remaining = Math.max(1, Math.ceil(seconds));
    const title =
      statusCode === 503 ? "Provisioning Queue Busy" : "High Traffic Rate Limit";
    const updateText = () => {
      els.trafficBannerTitle.textContent = title;
      els.trafficBannerMessage.textContent = `High traffic — retrying automatically in ${remaining}s...`;
      els.trafficCountdownPill.textContent = `${remaining}s`;
    };
    updateText();
    els.trafficBanner.classList.remove("hidden");
    state.trafficCountdownTimer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearTrafficCountdownTimer();
        els.trafficBannerMessage.textContent = "Retrying request now...";
        els.trafficCountdownPill.textContent = "...";
      } else {
        updateText();
      }
    }, 1000);
  }

  function hideTrafficBanner() {
    clearTrafficCountdownTimer();
    els.trafficBanner.classList.add("hidden");
  }

  function waitWithTrafficCountdown(seconds, statusCode = 429) {
    showTrafficBanner(seconds, statusCode);
    return new Promise((resolve) => {
      setTimeout(resolve, Math.max(1, seconds) * 1000);
    });
  }

  async function apiFetch(url, options = {}) {
    const { skipAutoRetry = false, maxRetries = 4, ...fetchOptions } = options;
    const opts = {
      credentials: "same-origin",
      headers: {
        ...(fetchOptions.body ? { "Content-Type": "application/json" } : {}),
        ...(fetchOptions.headers || {})
      },
      ...fetchOptions
    };

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      const response = await fetch(url, opts);
      const contentType = response.headers.get("content-type") || "";
      let payload = null;
      if (contentType.includes("application/json")) {
        payload = await response.json();
      } else {
        const text = await response.text();
        payload = { detail: text };
      }

      if (response.status === 429 || response.status === 503) {
        const retryAfter = parseRetryAfterSeconds(response, payload);
        if (!skipAutoRetry && attempt < maxRetries) {
          await waitWithTrafficCountdown(retryAfter, response.status);
          continue;
        }
        const errMsg =
          (payload && (payload.error || payload.detail || payload.message)) ||
          `Server busy (${response.status})`;
        const err = new Error(errMsg);
        err.status = response.status;
        err.payload = payload;
        err.retryAfter = retryAfter;
        throw err;
      }

      if (!response.ok) {
        const errMsg =
          (payload && (payload.error || payload.detail || payload.message)) ||
          `Request failed (${response.status})`;
        const err = new Error(errMsg);
        err.status = response.status;
        err.payload = payload;
        throw err;
      }

      hideTrafficBanner();
      return payload;
    }
  }

  /* ---------------- Banners & Helpers ---------------- */
  function showGlobalBanner(type, title, message) {
    els.globalBannerBox.className = `banner banner-${type}`;
    els.globalBannerTitle.textContent = title;
    els.globalBannerMessage.textContent = message;
    els.globalBanner.classList.remove("hidden");
  }

  function hideGlobalBanner() {
    els.globalBanner.classList.add("hidden");
  }

  function showModalBanner(type, title, message) {
    els.modalBanner.className = `banner banner-${type}`;
    els.modalBannerTitle.textContent = title;
    els.modalBannerText.textContent = message;
    els.modalBanner.classList.remove("hidden");
  }

  function hideModalBanner() {
    els.modalBanner.classList.add("hidden");
  }

  function formatTimeStamp() {
    const now = new Date();
    return now.toTimeString().slice(0, 8);
  }

  function appendLog(message, level = "muted") {
    const line = document.createElement("div");
    line.className = `log-line log-${level}`;
    line.textContent = `[${formatTimeStamp()}] ${message}`;
    els.executionLog.appendChild(line);
    els.executionLog.scrollTop = els.executionLog.scrollHeight;
  }

  function clearLog() {
    els.executionLog.innerHTML = "";
  }

  function sanitizeSaId(raw) {
    let cleaned = String(raw || "")
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-+/, "");

    if (!cleaned || !/^[a-z]/.test(cleaned)) {
      cleaned = "sa-" + cleaned.replace(/^[^a-z]+/, "");
    }
    cleaned = cleaned.slice(0, 30).replace(/-+$/, "");
    while (cleaned.length < 6) {
      cleaned += "0";
    }
    return cleaned.slice(0, 30);
  }

  function makeDefaultSaId(prefix, projectId) {
    const cleanPrefix = (prefix || "auto-key").toLowerCase().replace(/[^a-z0-9-]/g, "-");
    if (!projectId) {
      return sanitizeSaId(`${cleanPrefix}-sa`);
    }
    const suffix = projectId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 10);
    return sanitizeSaId(`${cleanPrefix}-${suffix || "sa"}`);
  }

  function isFullServiceAccountEmail(value) {
    return /^[a-z0-9._-]+@[a-z0-9.-]+\.gserviceaccount\.com$/i.test(String(value || "").trim());
  }

  function validateSaId(saId) {
    if (!saId) return "Service Account ID or email is required.";
    if (isFullServiceAccountEmail(saId)) {
      return null;
    }
    if (saId.length < 6 || saId.length > 30) {
      return "Must be 6 to 30 characters (or a full .gserviceaccount.com email).";
    }
    if (!/^[a-z][a-z0-9-]*[a-z0-9]$/.test(saId)) {
      return "Must start with a lowercase letter and use only lowercase letters, digits, and hyphens.";
    }
    return null;
  }

  function updateSaValidationUI() {
    const val = els.saIdInput.value.trim();
    const err = validateSaId(val);
    if (err) {
      els.saIdValidationMsg.textContent = err;
      els.saIdValidationMsg.classList.add("error-text");
    } else if (isFullServiceAccountEmail(val)) {
      els.saIdValidationMsg.textContent = "Valid existing Service Account email";
      els.saIdValidationMsg.classList.remove("error-text");
    } else {
      els.saIdValidationMsg.textContent = "Valid Service Account ID (6–30 chars)";
      els.saIdValidationMsg.classList.remove("error-text");
    }
    updateStartButtonState();
  }

  /* ---------------- Normalization Helpers ---------------- */
  function normalizeOrg(raw) {
    const rawName = raw.name || "";
    const idFromName = rawName.startsWith("organizations/")
      ? rawName.split("/")[1]
      : rawName;
    const id = String(raw.id || raw.organization_id || idFromName || "").trim();
    const displayName = raw.display_name || raw.displayName || id || "Organization";
    return {
      id,
      displayName
    };
  }

  function normalizeProject(raw) {
    const projectId = String(raw.project_id || raw.projectId || raw.id || "").trim();
    const displayName = raw.display_name || raw.displayName || raw.name || projectId;
    let orgId = raw.organization_id || raw.org_id || "";
    if (!orgId && raw.parent && raw.parent.type === "organization" && raw.parent.id) {
      orgId = String(raw.parent.id);
    }
    if (!orgId && typeof raw.parent === "string" && raw.parent.startsWith("organizations/")) {
      orgId = raw.parent.split("/")[1];
    }
    const lifecycle = raw.lifecycleState || raw.lifecycle_state || raw.state || "ACTIVE";
    return {
      projectId,
      displayName,
      organizationId: String(orgId || "").trim(),
      state: lifecycle
    };
  }

  /* ---------------- Health, Auth & Config Rendering ---------------- */
  function renderHealthStatus(health) {
    if (!health || health.status !== "ok") {
      els.healthStatusBadge.className = "footer-subtle-status";
      els.healthStatusText.textContent = "Offline";
      els.healthStatusBadge.title = "Unable to verify backend health";
      return;
    }

    const active = typeof health.active_jobs === "number" ? health.active_jobs : null;
    const maxJobs =
      typeof health.max_concurrent_jobs === "number" ? health.max_concurrent_jobs : null;
    const queued = typeof health.queued_jobs === "number" ? health.queued_jobs : 0;

    if (active !== null && maxJobs !== null && maxJobs > 0) {
      const nearCapacity = active >= maxJobs;
      els.healthStatusBadge.className = "footer-subtle-status";
      els.healthStatusText.textContent = nearCapacity
        ? `High Load (${active}/${maxJobs})`
        : "Online";
      els.healthStatusBadge.title = `Version ${health.version || "1.0"} | Active: ${active}/${maxJobs} | Queued: ${queued}`;
    } else {
      els.healthStatusBadge.className = "footer-subtle-status";
      els.healthStatusText.textContent = "Online";
      els.healthStatusBadge.title = `Version ${health.version || "1.0"}`;
    }
  }

  async function loadHealthStatus() {
    try {
      const health = await apiFetch("/api/health", { skipAutoRetry: true });
      renderHealthStatus(health);
    } catch (_) {
      renderHealthStatus(null);
    }
  }

  function renderConfigStatus() {
    if (state.config.configured) {
      els.configStatusBadge.className = "hidden";
      els.configStatusText.textContent = "Ready";
    } else {
      els.configStatusBadge.className = "hidden";
      els.configStatusText.textContent = "Setup Needed";
    }

    const dynamicDefaultRedirect = getDefaultRedirectUri();
    const configuredRedirect = state.config.redirect_uri || "";
    const shouldUseDynamicOrigin =
      !configuredRedirect ||
      (!state.config.configured &&
        configuredRedirect === "http://localhost:8765/auth/callback");
    const effectiveRedirectUri = shouldUseDynamicOrigin
      ? dynamicDefaultRedirect
      : configuredRedirect;

    // Demo visibility
    const demoAllowed = state.config.demo_enabled !== false;
    els.tryDemoBtn.classList.toggle("hidden", !demoAllowed);
    els.modalDemoBtn.classList.toggle("hidden", !demoAllowed);
    els.authorizeCtaBtn.disabled = false;
    els.authorizeCtaBtn.title = "";

    // Populate modal fields
    const fb = state.config.firebase || {};
    els.cfgFirebaseApiKey.value = fb.apiKey || "";
    els.cfgFirebaseAuthDomain.value = fb.authDomain || "";
    els.cfgFirebaseProjectId.value = fb.projectId || "";
    els.cfgFirebaseAppId.value = fb.appId || "";
    els.cfgClientId.value = state.config.client_id || "";
    els.cfgRedirectUri.placeholder = dynamicDefaultRedirect;
    els.cfgRedirectUri.value = effectiveRedirectUri;
    els.redirectPreviewValue.textContent = effectiveRedirectUri;
    els.cfgSaPrefix.value = state.config.default_sa_prefix || "auto-key";

    if (state.config.has_client_secret) {
      els.secretSavedHint.classList.remove("hidden");
      els.cfgClientSecret.placeholder = "•••••••• (already saved)";
    } else {
      els.secretSavedHint.classList.add("hidden");
      els.cfgClientSecret.placeholder = "GOCSPX-...";
    }
  }

  function renderAuthView() {
    const { authenticated, demo_mode, user } = state.auth;
    if (authenticated) {
      els.authLandingSection.classList.add("hidden");
      els.workspaceSection.classList.remove("hidden");
      els.userAccountMenu.classList.remove("hidden");

      const displayName = (user && (user.name || user.email)) || "Authenticated User";
      const email = (user && user.email) || "";
      els.userName.textContent = displayName;
      els.userEmail.textContent = email;

      if (user && user.picture) {
        const img = document.createElement("img");
        img.src = user.picture;
        img.alt = displayName;
        els.userAvatar.innerHTML = "";
        els.userAvatar.appendChild(img);
      } else {
        els.userAvatar.textContent = displayName.charAt(0).toUpperCase();
      }

      if (demo_mode) {
        els.demoModeBadge.classList.remove("hidden");
        els.demoBanner.classList.remove("hidden");
      } else {
        els.demoModeBadge.classList.add("hidden");
        els.demoBanner.classList.add("hidden");
      }
    } else {
      els.authLandingSection.classList.remove("hidden");
      els.workspaceSection.classList.add("hidden");
      els.userAccountMenu.classList.add("hidden");
    }
  }

  /* ---------------- OAuth Setup Modal ---------------- */
  function openOAuthModal(notice = null) {
    hideModalBanner();
    els.cfgClientSecret.value = "";
    renderConfigStatus();
    if (notice) {
      showModalBanner(notice.type, notice.title, notice.text);
    }
    els.oauthModalOverlay.classList.remove("hidden");
    els.cfgClientId.focus();
  }

  function closeOAuthModal() {
    els.oauthModalOverlay.classList.add("hidden");
  }

  function openBrandModal({ mode = "welcome", filename = "" } = {}) {
    if (!els.brandModalOverlay) return;
    const isDownload = mode === "download";
    if (isDownload) {
      els.brandModalTag.textContent = "GCP AUTO-KEY • KEY DOWNLOADED";
      els.brandModalTitle.textContent = "JSON Key Downloaded!";
      els.brandModalSubtitle.textContent =
        "Your key is saved locally & wiped from server RAM.";
      els.brandDownloadFileRow.classList.remove("hidden");
      els.brandDownloadFileName.textContent = filename || "gcp-service-account-key.json";
      els.brandRedownloadBtn.classList.remove("hidden");
      els.brandContinueBtn.textContent = "Done ✓";
    } else {
      els.brandModalTag.textContent = "GCP AUTO-KEY";
      els.brandModalTitle.textContent = "GCP Auto-Key Provisioner";
      els.brandModalSubtitle.textContent =
        "Instant 1-Click GCP JSON Automation";
      els.brandDownloadFileRow.classList.add("hidden");
      els.brandRedownloadBtn.classList.add("hidden");
      els.brandContinueBtn.textContent = "Continue →";
    }
    els.brandModalOverlay.classList.remove("hidden");
  }

  function closeBrandModal() {
    if (els.brandModalOverlay) {
      els.brandModalOverlay.classList.add("hidden");
    }
  }

  async function handleSaveConfig(event) {
    event.preventDefault();
    hideModalBanner();

    const fbApiKey = els.cfgFirebaseApiKey.value.trim();
    const fbAuthDomain = els.cfgFirebaseAuthDomain.value.trim();
    const fbProjectId = els.cfgFirebaseProjectId.value.trim();
    const fbAppId = els.cfgFirebaseAppId.value.trim();
    const hasFirebase = Boolean(fbApiKey && fbAuthDomain && fbProjectId);

    const clientId = els.cfgClientId.value.trim();
    const clientSecret = els.cfgClientSecret.value.trim();
    const redirectUri = els.cfgRedirectUri.value.trim();
    const defaultSaPrefix = els.cfgSaPrefix.value.trim() || "auto-key";

    if (!hasFirebase && !clientId) {
      showModalBanner(
        "error",
        "Missing Auth Configuration",
        "Enter Firebase Web Config (API Key, Auth Domain, Project ID) OR Google OAuth Client ID & Secret."
      );
      return;
    }

    if (!hasFirebase && !clientSecret && !state.config.has_client_secret) {
      showModalBanner(
        "error",
        "Missing Client Secret",
        "Please enter your OAuth Client Secret from Google Cloud Console."
      );
      return;
    }

    const body = {
      firebase_api_key: fbApiKey,
      firebase_auth_domain: fbAuthDomain,
      firebase_project_id: fbProjectId,
      firebase_app_id: fbAppId,
      client_id: clientId,
      redirect_uri: redirectUri,
      default_sa_prefix: defaultSaPrefix
    };
    if (clientSecret) {
      body.client_secret = clientSecret;
    }

    els.saveConfigBtn.disabled = true;
    els.saveConfigBtn.textContent = "Saving...";

    try {
      const updated = await apiFetch("/api/config", {
        method: "POST",
        body: JSON.stringify(body)
      });
      state.config = { ...state.config, ...updated };
      renderConfigStatus();
      if (!state.saIdTouched) {
        els.saIdInput.value = makeDefaultSaId(
          state.config.default_sa_prefix,
          state.selectedProjectId
        );
        updateSaValidationUI();
      }
      closeOAuthModal();
      showGlobalBanner(
        "success",
        "OAuth Configuration Saved",
        "Your Google OAuth Client ID and settings have been saved locally. You can now authorize your Google account."
      );
    } catch (err) {
      showModalBanner("error", "Save Failed", err.message);
    } finally {
      els.saveConfigBtn.disabled = false;
      els.saveConfigBtn.textContent = "Save OAuth Config";
    }
  }

  /* ---------------- Auth Actions ---------------- */
  function loadExternalScript(src) {
    return new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[src="${src}"]`);
      if (existing) {
        resolve();
        return;
      }
      const script = document.createElement("script");
      script.src = src;
      script.async = true;
      script.onload = () => resolve();
      script.onerror = () => reject(new Error(`Failed to load ${src}`));
      document.head.appendChild(script);
    });
  }

  async function ensureFirebaseApp() {
    if (!state.firebaseSdkLoaded) {
      await loadExternalScript("https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js");
      await loadExternalScript("https://www.gstatic.com/firebasejs/10.14.1/firebase-auth-compat.js");
      state.firebaseSdkLoaded = true;
    }
    const fbCfg = state.config.firebase || {};
    if (!window.firebase) {
      throw new Error("Firebase SDK failed to initialize.");
    }
    if (!window.firebase.apps || window.firebase.apps.length === 0) {
      window.firebase.initializeApp(fbCfg);
    }
    return window.firebase;
  }

  function buildFirebaseGoogleProvider(fb) {
    const provider = new fb.auth.GoogleAuthProvider();
    provider.addScope("https://www.googleapis.com/auth/cloud-platform");
    provider.setCustomParameters({ prompt: "select_account consent" });
    return provider;
  }

  async function completeFirebaseBackendLogin(result) {
    if (!result) return false;
    // Firebase Compat signInWithPopup/getRedirectResult returns { credential, user } without _tokenResponse,
    // so check result.credential first, then modular credentialFromResult/_tokenResponse fallbacks.
    const cred =
      (result && result.credential) ||
      (window.firebase &&
        window.firebase.auth &&
        window.firebase.auth.GoogleAuthProvider &&
        window.firebase.auth.GoogleAuthProvider.credentialFromResult(result)) ||
      null;
    const accessToken =
      (cred && cred.accessToken) ||
      (result && result._tokenResponse && result._tokenResponse.oauthAccessToken) ||
      "";
    if (!accessToken) {
      throw new Error("Google sign-in did not return an OAuth access token. Please allow requested permissions.");
    }
    const res = await apiFetch("/api/auth/firebase", {
      method: "POST",
      body: JSON.stringify({ access_token: accessToken })
    });
    state.auth = {
      authenticated: true,
      demo_mode: false,
      user: res.user || null
    };
    renderAuthView();
    showGlobalBanner(
      "success",
      "Google Account Authorized",
      "Signed in via Google. Provisioning your project and downloading JSON key automatically..."
    );
    await loadResources();
    return true;
  }

  async function signInWithFirebasePopup() {
    els.authorizeCtaBtn.disabled = true;
    try {
      let popupPromise = null;
      let provider = null;
      // Call signInWithPopup synchronously inside the user click gesture when SDK is preloaded.
      if (state.firebaseSdkLoaded && window.firebase && window.firebase.apps && window.firebase.apps.length > 0) {
        provider = buildFirebaseGoogleProvider(window.firebase);
        popupPromise = window.firebase.auth().signInWithPopup(provider);
      } else {
        const fb = await ensureFirebaseApp();
        provider = buildFirebaseGoogleProvider(fb);
        popupPromise = fb.auth().signInWithPopup(provider);
      }

      const result = await popupPromise;
      await completeFirebaseBackendLogin(result);
    } catch (err) {
      const code = err && err.code ? String(err.code) : "";
      if (
        (code === "auth/popup-blocked" || code === "auth/operation-not-supported-in-this-environment") &&
        window.firebase &&
        window.firebase.apps &&
        window.firebase.apps.length > 0
      ) {
        try {
          const provider = buildFirebaseGoogleProvider(window.firebase);
          await window.firebase.auth().signInWithRedirect(provider);
          return;
        } catch (redirErr) {
          showGlobalBanner(
            "error",
            "Google Sign-In Failed",
            redirErr.message || "Could not redirect to Google authorization."
          );
          return;
        }
      }
      showGlobalBanner(
        "error",
        "Google Sign-In Failed",
        err.message || "Could not complete Google authorization."
      );
    } finally {
      els.authorizeCtaBtn.disabled = false;
    }
  }

  function handleAuthorizeClick() {
    if (!state.config.configured) {
      openOAuthModal({
        type: "info",
        title: "One-Time Auth Setup Required",
        text: "Configure Firebase Web Config or Google OAuth Client ID & Secret in Admin Setup (or .env on your server)."
      });
      return;
    }
    if (state.config.auth_mode === "firebase") {
      signInWithFirebasePopup();
      return;
    }
    window.location.href = "/api/auth/login";
  }

  function handleDemoClick() {
    window.location.href = "/api/auth/login?demo=1";
  }

  async function handleLogout() {
    stopPolling();
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_) {
      // Clear client state even if session already expired
    }
    state.auth = { authenticated: false, demo_mode: false, user: null };
    state.organizations = [];
    state.projects = [];
    state.selectedOrgId = "";
    state.selectedProjectId = "";
    state.autoTriggeredInitial = false;
    state.lastJobData = null;
    state.downloadedKeyBlob = null;
    state.downloadedKeyFilename = null;
    state.downloadedKeyJobId = null;
    resetPipelineUI();
    renderAuthView();
    showGlobalBanner("info", "Signed Out", "Your local session has been cleared.");
  }

  /* ---------------- GCP Resources ---------------- */
  async function loadResources() {
    els.resourcesLoadingState.classList.remove("hidden");
    els.resourcesErrorBanner.classList.add("hidden");
    els.refreshResourcesBtn.disabled = true;

    try {
      const data = await apiFetch("/api/gcp/resources");
      const rawOrgs = Array.isArray(data.organizations) ? data.organizations : [];
      const rawProjects = Array.isArray(data.projects) ? data.projects : [];

      state.organizations = rawOrgs.map(normalizeOrg).filter((o) => o.id);
      state.projects = rawProjects.map(normalizeProject).filter((p) => p.projectId);

      renderResourceSelectors();

      // Auto-select preferred project cleanly without forcing auto-provision/download
      if (state.projects.length >= 1 && !state.autoTriggeredInitial) {
        state.autoTriggeredInitial = true;
        const preferred =
          state.projects.find((p) => (p.displayName || "").toLowerCase() === "my first project") ||
          state.projects[0];
        selectProject(preferred.projectId, { triggerAuto: state.autoProvision });
      } else if (state.projects.length === 0 && !state.autoTriggeredInitial) {
        state.autoTriggeredInitial = true;
        selectProject("auto-create-new", { triggerAuto: state.autoProvision });
      } else if (state.projects.length > 0 && state.selectedProjectId) {
        const stillExists = state.projects.some((p) => p.projectId === state.selectedProjectId);
        if (!stillExists) {
          selectProject("", { triggerAuto: false });
        }
      }
    } catch (err) {
      els.resourcesErrorText.textContent = err.message;
      els.resourcesErrorBanner.classList.remove("hidden");
    } finally {
      els.resourcesLoadingState.classList.add("hidden");
      els.refreshResourcesBtn.disabled = false;
    }
  }

  function renderResourceSelectors() {
    // Organizations
    els.orgSelect.innerHTML = "";
    const defaultOrgOpt = document.createElement("option");
    defaultOrgOpt.value = "";
    defaultOrgOpt.textContent =
      state.organizations.length > 0
        ? "Auto / Project-only scope"
        : "No organization accessible (Project-only scope)";
    els.orgSelect.appendChild(defaultOrgOpt);

    for (const org of state.organizations) {
      const opt = document.createElement("option");
      opt.value = org.id;
      opt.textContent = `${org.displayName} (${org.id})`;
      els.orgSelect.appendChild(opt);
    }
    els.orgSelect.value = state.selectedOrgId;

    // Projects dropdown
    els.projectSelect.innerHTML = "";
    const defaultProjOpt = document.createElement("option");
    defaultProjOpt.value = "";
    defaultProjOpt.textContent =
      state.projects.length > 0
        ? "Select a target GCP project..."
        : "No accessible GCP projects found";
    els.projectSelect.appendChild(defaultProjOpt);

    for (const proj of state.projects) {
      const opt = document.createElement("option");
      opt.value = proj.projectId;
      opt.textContent = `${proj.displayName} (${proj.projectId})`;
      els.projectSelect.appendChild(opt);
    }
    const autoNewOpt = document.createElement("option");
    autoNewOpt.value = "auto-create-new";
    autoNewOpt.textContent =
      state.projects.length === 0
        ? "Auto-Create New GCP Project (no active projects)"
        : "+ Create Brand New GCP Project automatically";
    els.projectSelect.appendChild(autoNewOpt);

    els.projectSelect.value = state.selectedProjectId;
    els.projectCountBadge.textContent = `${state.projects.length} project${state.projects.length === 1 ? "" : "s"}`;

    // Quick-select project cards when <= 6 projects
    els.projectQuickList.innerHTML = "";
    if (state.projects.length > 0 && state.projects.length <= 6) {
      for (const proj of state.projects) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className =
          "project-pill-btn" +
          (proj.projectId === state.selectedProjectId ? " active" : "");
        btn.dataset.projectId = proj.projectId;

        const nameEl = document.createElement("span");
        nameEl.className = "project-pill-name";
        nameEl.textContent = proj.displayName;

        const idEl = document.createElement("span");
        idEl.className = "project-pill-id";
        idEl.textContent = proj.projectId;

        btn.appendChild(nameEl);
        btn.appendChild(idEl);
        btn.addEventListener("click", () => {
          selectProject(proj.projectId, { triggerAuto: state.autoProvision });
        });
        els.projectQuickList.appendChild(btn);
      }
      els.projectQuickList.classList.remove("hidden");
    } else {
      els.projectQuickList.classList.add("hidden");
    }

    updateStartButtonState();
  }

  function selectProject(projectId, { triggerAuto = true } = {}) {
    state.selectedProjectId = projectId;
    els.projectSelect.value = projectId;

    // Highlight quick card
    for (const card of els.projectQuickList.querySelectorAll(".project-pill-btn")) {
      card.classList.toggle("active", card.dataset.projectId === projectId);
    }

    // Match parent organization automatically if known
    const projObj = state.projects.find((p) => p.projectId === projectId);
    if (projObj && projObj.organizationId) {
      const hasOrg = state.organizations.some((o) => o.id === projObj.organizationId);
      if (hasOrg) {
        state.selectedOrgId = projObj.organizationId;
        els.orgSelect.value = projObj.organizationId;
      }
    }

    if (!state.saIdTouched) {
      els.saIdInput.value = makeDefaultSaId(state.config.default_sa_prefix, projectId);
      updateSaValidationUI();
    } else {
      updateStartButtonState();
    }

    if (projectId && triggerAuto && state.autoProvision && !state.isProvisioning) {
      startProvisioning();
    }
  }

  function updateStartButtonState() {
    const hasProject = Boolean(state.selectedProjectId);
    const saValid = !validateSaId(els.saIdInput.value.trim());
    els.startProvisionBtn.disabled = !hasProject || !saValid || state.isProvisioning;
  }

  /* ---------------- Pipeline & Provisioning ---------------- */
  function normalizeStepStatus(raw) {
    const val = String(raw || "pending").toLowerCase();
    if (val === "completed" || val === "success" || val === "done") return "done";
    if (val === "failed" || val === "error") return "error";
    if (val === "warning" || val === "warn") return "warning";
    if (val === "running" || val === "in_progress") return "running";
    if (val === "skipped") return "skipped";
    return "pending";
  }

  function stepStatusLabel(status) {
    switch (status) {
      case "running":
        return "Running";
      case "done":
        return "Done";
      case "warning":
        return "Warning";
      case "error":
        return "Error";
      case "skipped":
        return "Skipped";
      default:
        return "Pending";
    }
  }

  function stepPillClass(status) {
    switch (status) {
      case "running":
        return "pill pill-blue";
      case "done":
        return "pill pill-emerald";
      case "warning":
        return "pill pill-amber";
      case "error":
        return "pill pill-red";
      default:
        return "pill pill-muted";
    }
  }

  function buildStepIcon(status, index) {
    if (status === "running") {
      return '<span class="spinner" aria-hidden="true"></span>';
    }
    if (status === "done") {
      return '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 13L9 17L19 7" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    }
    if (status === "warning") {
      return '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 9V13M12 17H12.01M10.29 3.86L1.82 18A2 2 0 0 0 3.53 21H20.47A2 2 0 0 0 22.18 18L13.71 3.86A2 2 0 0 0 10.29 3.86Z" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    }
    if (status === "error") {
      return '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M18 6L6 18M6 6L18 18" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></svg>';
    }
    return `<span>${index + 1}</span>`;
  }

  function renderPipelineSteps(steps) {
    const merged = DEFAULT_STEPS.map((def, idx) => {
      const match =
        (Array.isArray(steps) && steps.find((s) => s.id === def.id)) ||
        (Array.isArray(steps) && steps[idx]) ||
        null;
      return {
        id: (match && match.id) || def.id,
        label: (match && match.label) || def.label,
        status: normalizeStepStatus(match ? match.status : "pending"),
        detail: (match && match.detail) || def.detail
      };
    });

    els.pipelineStepsList.innerHTML = "";
    merged.forEach((step, idx) => {
      const li = document.createElement("li");
      li.className = `pipeline-step status-${step.status}`;

      const indicator = document.createElement("div");
      indicator.className = "step-indicator";
      indicator.innerHTML = buildStepIcon(step.status, idx);

      const body = document.createElement("div");
      body.className = "step-body";

      const title = document.createElement("div");
      title.className = "step-title";
      title.textContent = step.label;

      const detail = document.createElement("div");
      detail.className = "step-detail";
      detail.textContent = step.detail || "";

      body.appendChild(title);
      body.appendChild(detail);

      const pill = document.createElement("span");
      pill.className = stepPillClass(step.status);
      pill.textContent = stepStatusLabel(step.status);

      li.appendChild(indicator);
      li.appendChild(body);
      li.appendChild(pill);

      els.pipelineStepsList.appendChild(li);
    });

    return merged;
  }

  function resetPipelineUI() {
    els.jobStatusPill.className = "pill pill-muted";
    els.jobStatusPill.textContent = "Idle";
    els.pipelineSubtitle.textContent = "Waiting for project selection to begin automation.";
    els.jobWarningBanner.classList.add("hidden");
    els.jobErrorBanner.classList.add("hidden");
    els.keyReadyBanner.classList.add("hidden");
    els.summaryCard.classList.add("hidden");
    els.jobElapsedText.textContent = "0.0s";
    clearLog();
    appendLog("Ready. Pick a project or click Provision to start.", "muted");
    renderPipelineSteps(DEFAULT_STEPS);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
    if (state.elapsedTimer) {
      clearInterval(state.elapsedTimer);
      state.elapsedTimer = null;
    }
  }

  function getAdaptivePollDelayMs(pollCount) {
    if (pollCount <= 6) return 450;
    if (pollCount <= 12) return 850;
    return 1300;
  }

  function scheduleNextPoll(delayMs) {
    if (!state.isProvisioning || !state.currentJobId) return;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
    }
    state.pollTimer = setTimeout(pollProvisionStatus, delayMs);
  }

  async function startProvisioning() {
    if (state.isProvisioning) return;

    const projectId = state.selectedProjectId;
    if (!projectId) {
      showGlobalBanner("error", "No Project Selected", "Please select a target GCP project first.");
      return;
    }

    const saId = els.saIdInput.value.trim();
    const saErr = validateSaId(saId);
    if (saErr) {
      updateSaValidationUI();
      showGlobalBanner("error", "Invalid Service Account ID", saErr);
      return;
    }

    stopPolling();
    state.isProvisioning = true;
    state.currentJobId = null;
    state.pollCount = 0;
    state.lastJobData = null;
    state.downloadedKeyBlob = null;
    state.downloadedKeyFilename = null;
    state.downloadedKeyJobId = null;
    state.prevStepSnapshots.clear();
    updateStartButtonState();

    // Reset output UI
    els.jobWarningBanner.classList.add("hidden");
    els.jobErrorBanner.classList.add("hidden");
    els.keyReadyBanner.classList.add("hidden");
    els.summaryCard.classList.add("hidden");

    els.jobStatusPill.className = "pill pill-blue";
    els.jobStatusPill.textContent = "Running";
    els.pipelineSubtitle.textContent = `Provisioning ${projectId} (${saId})...`;

    state.jobStartTime = Date.now();
    els.jobElapsedText.textContent = "0.0s";
    state.elapsedTimer = setInterval(() => {
      const secs = (Date.now() - state.jobStartTime) / 1000;
      els.jobElapsedText.textContent = `${secs.toFixed(1)}s`;
    }, 100);

    clearLog();
    appendLog(`Starting provisioning on project "${projectId}"...`, "info");
    renderPipelineSteps(DEFAULT_STEPS);

    const payload = {
      project_id: projectId,
      organization_id: state.selectedOrgId || null,
      service_account_id: saId,
      service_account_display_name:
        els.saDisplayNameInput.value.trim() || "Auto-Provisioned Platform Key",
      disable_org_policies: els.optDisableOrgPolicies.checked,
      grant_roles: els.optGrantRoles.checked,
      create_key: els.optCreateKey.checked
    };

    try {
      const startRes = await apiFetch("/api/provision/start", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      state.currentJobId = startRes.job_id;
      appendLog(`Job created: ${state.currentJobId}`, "info");

      // Immediate first poll, then adaptive polling (800ms -> 1200ms -> 1500ms)
      await pollProvisionStatus();
    } catch (err) {
      finishProvisioningWithError(err.message);
    }
  }

  async function pollProvisionStatus() {
    if (!state.currentJobId || !state.isProvisioning) return;
    const jobId = state.currentJobId;
    state.pollCount += 1;

    try {
      const job = await apiFetch(`/api/provision/status/${encodeURIComponent(jobId)}`, {
        skipAutoRetry: true
      });
      hideTrafficBanner();
      state.lastJobData = job;
      if (job.project_id && job.project_id !== "auto-create-new" && job.project_id !== state.selectedProjectId) {
        appendLog(
          `Switched target project to newly created GCP project: ${job.project_id}`,
          "info"
        );
        state.selectedProjectId = job.project_id;
      }

      const normalizedSteps = renderPipelineSteps(job.steps || []);
      for (const s of normalizedSteps) {
        const snapshot = `${s.status}|${s.detail}`;
        if (state.prevStepSnapshots.get(s.id) !== snapshot) {
          state.prevStepSnapshots.set(s.id, snapshot);
          if (s.status !== "pending") {
            const level =
              s.status === "done"
                ? "done"
                : s.status === "warning"
                  ? "warning"
                  : s.status === "error"
                    ? "error"
                    : "info";
            appendLog(`[${s.label}] ${s.status.toUpperCase()}: ${s.detail}`, level);
          }
        }
      }

      // Check for warnings
      const warnings = normalizedSteps.filter((s) => s.status === "warning");
      if (warnings.length > 0) {
        els.jobWarningText.textContent = warnings
          .map((w) => `${w.label}: ${w.detail}`)
          .join(" | ");
        els.jobWarningBanner.classList.remove("hidden");
      }

      // Auto-download as soon as key_ready === true (and not yet downloaded/burned)
      if (job.key_ready && !job.key_downloaded && !state.downloadedJobIds.has(jobId)) {
        state.downloadedJobIds.add(jobId);
        appendLog(
          `Private key ready (${job.key_filename || "service-account-key.json"}). Triggering automatic download & server wipe...`,
          "done"
        );
        await triggerKeyDownload(jobId, job.key_filename);
      }

      if (job.status === "completed") {
        stopPolling();
        state.isProvisioning = false;
        updateStartButtonState();
        loadHealthStatus();

        els.jobStatusPill.className =
          warnings.length > 0 ? "pill pill-amber" : "pill pill-emerald";
        els.jobStatusPill.textContent =
          warnings.length > 0 ? "Completed (Warnings)" : "Completed";
        els.pipelineSubtitle.textContent = `Finished provisioning ${state.selectedProjectId}.`;

        if (job.key_ready || job.key_downloaded) {
          els.keyReadyTitle.textContent = state.auth.demo_mode
            ? "Demo JSON Key Ready"
            : "JSON Key Downloaded";
          els.keyReadySubtitle.textContent =
            state.downloadedKeyFilename || job.key_filename || "service-account-key.json";
          els.keyReadyBanner.classList.remove("hidden");
        }

        renderSummaryCard(job);
        appendLog("Provisioning completed successfully.", "done");
      } else if (job.status === "failed") {
        finishProvisioningWithError(job.error || "One or more provisioning steps failed.", job);
      } else {
        scheduleNextPoll(getAdaptivePollDelayMs(state.pollCount));
      }
    } catch (err) {
      if (err.status === 429 || err.status === 503) {
        const retrySec = err.retryAfter || 3;
        showTrafficBanner(retrySec, err.status);
        appendLog(
          `Traffic throttle (${err.status}) — retrying status poll in ${retrySec}s...`,
          "warning"
        );
        scheduleNextPoll(retrySec * 1000);
        return;
      }
      finishProvisioningWithError(err.message);
    }
  }

  function finishProvisioningWithError(errorMessage, jobData = null) {
    stopPolling();
    state.isProvisioning = false;
    updateStartButtonState();

    els.jobStatusPill.className = "pill pill-red";
    els.jobStatusPill.textContent = "Failed";
    els.pipelineSubtitle.textContent = `Provisioning stopped on ${state.selectedProjectId || "project"}.`;

    els.jobErrorText.textContent = errorMessage;
    els.jobErrorBanner.classList.remove("hidden");
    appendLog(`ERROR: ${errorMessage}`, "error");

    if (jobData) {
      renderSummaryCard(jobData);
    }
  }

  function saveBlobLocally(blob, filename) {
    const blobUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = blobUrl;
    anchor.download = filename || "gcp-service-account-key.json";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    setTimeout(() => URL.revokeObjectURL(blobUrl), 2500);
  }

  async function triggerKeyDownload(jobId, fallbackFilename) {
    const maxRetries = 4;
    try {
      let res = null;
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        res = await fetch(`/api/provision/download/${encodeURIComponent(jobId)}`, {
          credentials: "same-origin"
        });
        if ((res.status === 429 || res.status === 503) && attempt < maxRetries) {
          let errPayload = null;
          try {
            errPayload = await res.json();
          } catch (_) {
            // ignore
          }
          const retrySec = parseRetryAfterSeconds(res, errPayload);
          appendLog(
            `Download throttled (${res.status}) — retrying in ${retrySec}s...`,
            "warning"
          );
          await waitWithTrafficCountdown(retrySec, res.status);
          continue;
        }
        break;
      }

      hideTrafficBanner();

      if (!res.ok) {
        let msg = `Download failed (${res.status})`;
        try {
          const errJson = await res.json();
          msg = errJson.error || errJson.detail || msg;
        } catch (_) {
          // ignore parse error
        }
        if (res.status === 410 || res.status === 404) {
          const burnedMsg =
            "Key already downloaded and permanently wiped from server RAM (Zero Key Retention). Click 'Provision & Download JSON Key' to generate a fresh key if needed.";
          appendLog(burnedMsg, "warning");
          showGlobalBanner("amber", "Key Already Wiped from Server", burnedMsg);
          return;
        }
        throw new Error(msg);
      }

      const disposition = res.headers.get("content-disposition") || "";
      let filename = fallbackFilename || "gcp-service-account-key.json";
      const match = disposition.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i);
      if (match && match[1]) {
        filename = decodeURIComponent(match[1]);
      }

      const blob = await res.blob();
      state.downloadedKeyBlob = blob;
      state.downloadedKeyFilename = filename;
      state.downloadedKeyJobId = jobId;

      saveBlobLocally(blob, filename);
      openBrandModal({ mode: "download", filename });
      appendLog(
        `Downloaded ${filename} (server RAM key burned immediately; local browser copy kept until page refresh/logout).`,
        "done"
      );
    } catch (err) {
      appendLog(`Automatic download failed: ${err.message}`, "error");
      showGlobalBanner(
        "error",
        "Key Download Error",
        `${err.message} You can try clicking "Download JSON Again".`
      );
    }
  }

  /* ---------------- Summary & Clipboard ---------------- */
  function formatResolvedRoles(resolvedRoles) {
    if (!Array.isArray(resolvedRoles) || resolvedRoles.length === 0) {
      return [];
    }
    return resolvedRoles.map((item) => {
      if (typeof item === "string") return item;
      if (item && typeof item === "object") {
        const title = item.title || item.label || item.name || "";
        const id = item.role || item.id || "";
        return title && id ? `${title} (${id})` : title || id || JSON.stringify(item);
      }
      return String(item);
    });
  }

  function renderSummaryCard(job) {
    const dl = els.summaryDetails;
    dl.innerHTML = "";

    const rows = [
      { label: "Project ID", value: (job && job.project_id) || state.selectedProjectId || "-" },
      { label: "Organization ID", value: state.selectedOrgId || "Project-only scope" },
      { label: "Service Account", value: job.service_account_email || els.saIdInput.value.trim(), mono: true },
      { label: "Key Filename", value: job.key_filename || (job.key_ready ? "Ready" : "Not created"), mono: true },
      { label: "Mode", value: state.auth.demo_mode ? "Demo Mode (Simulated Key)" : "Live Google Cloud" }
    ];

    for (const row of rows) {
      const dt = document.createElement("dt");
      dt.textContent = row.label;
      const dd = document.createElement("dd");
      dd.textContent = row.value;
      if (row.mono) dd.className = "mono";
      dl.appendChild(dt);
      dl.appendChild(dd);
    }

    const roles = formatResolvedRoles(job.resolved_roles);
    if (roles.length > 0) {
      const dt = document.createElement("dt");
      dt.textContent = "Granted IAM Roles";
      const dd = document.createElement("dd");
      const wrap = document.createElement("div");
      wrap.className = "role-tags";
      for (const role of roles) {
        const tag = document.createElement("span");
        tag.className = "role-tag";
        tag.textContent = role;
        wrap.appendChild(tag);
      }
      dd.appendChild(wrap);
      dl.appendChild(dt);
      dl.appendChild(dd);
    }

    els.summaryCard.classList.remove("hidden");
  }

  function buildSummaryText() {
    const job = state.lastJobData || {};
    const roles = formatResolvedRoles(job.resolved_roles);
    const lines = [
      "GCP Auto-Key Provisioning Summary",
      "---------------------------------",
      `Project ID: ${state.selectedProjectId || "-"}`,
      `Organization ID: ${state.selectedOrgId || "Project-only scope"}`,
      `Service Account: ${job.service_account_email || els.saIdInput.value.trim()}`,
      `Key Filename: ${job.key_filename || "N/A"}`,
      `Status: ${job.status || "unknown"}`,
      `Mode: ${state.auth.demo_mode ? "Demo" : "Live GCP"}`,
      `IAM Roles: ${roles.length > 0 ? roles.join(", ") : "N/A"}`
    ];
    return lines.join("\n");
  }

  async function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }

  /* ---------------- URL Query Handling ---------------- */
  function handleQueryParams() {
    const params = new URLSearchParams(window.location.search);
    const authParam = params.get("auth");
    const isDemo = params.get("demo") === "1";
    const errMsg = params.get("message");
    const inviteCodeParam = (params.get("code") || "").trim();

    if (authParam === "error") {
      showGlobalBanner(
        "error",
        "Google Authorization Failed",
        errMsg || "Could not complete Google OAuth sign-in. Please verify your OAuth Client ID and Redirect URI."
      );
    } else if (authParam === "success" && !isDemo) {
      showGlobalBanner(
        "success",
        "Google Account Authorized",
        "Loaded your Google Cloud account. Pick a project below to provision and download your JSON key."
      );
    }

    if (authParam || errMsg || params.has("demo") || params.has("code")) {
      window.history.replaceState({}, document.title, window.location.pathname);
    }
    return inviteCodeParam;
  }

  /* ---------------- Event Wiring ---------------- */
  function bindEvents() {
    els.closeGlobalBannerBtn.addEventListener("click", hideGlobalBanner);

    els.openOAuthSetupBtn.addEventListener("click", () => openOAuthModal());
    els.closeBrandModalBtn.addEventListener("click", closeBrandModal);
    els.brandContinueBtn.addEventListener("click", closeBrandModal);
    els.brandModalOverlay.addEventListener("click", (e) => {
      if (e.target === els.brandModalOverlay) closeBrandModal();
    });
    els.brandRedownloadBtn.addEventListener("click", () => {
      if (state.downloadedKeyBlob) {
        const fn = state.downloadedKeyFilename || "gcp-service-account-key.json";
        saveBlobLocally(state.downloadedKeyBlob, fn);
      }
    });

    els.switchToRealOAuthBtn.addEventListener("click", () => openOAuthModal());
    els.closeOAuthModalBtn.addEventListener("click", closeOAuthModal);
    els.cancelOAuthModalBtn.addEventListener("click", closeOAuthModal);
    els.oauthModalOverlay.addEventListener("click", (e) => {
      if (e.target === els.oauthModalOverlay) closeOAuthModal();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (!els.oauthModalOverlay.classList.contains("hidden")) closeOAuthModal();
        if (!els.brandModalOverlay.classList.contains("hidden")) closeBrandModal();
      }
    });

    els.cfgRedirectUri.addEventListener("input", () => {
      els.redirectPreviewValue.textContent =
        els.cfgRedirectUri.value.trim() || getDefaultRedirectUri();
    });

    els.toggleSecretVisBtn.addEventListener("click", () => {
      const isHidden = els.cfgClientSecret.type === "password";
      els.cfgClientSecret.type = isHidden ? "text" : "password";
      els.toggleSecretVisBtn.textContent = isHidden ? "Hide" : "Show";
    });

    for (const btn of document.querySelectorAll(".btn-copy-inline")) {
      btn.addEventListener("click", async () => {
        const targetEl = $(btn.dataset.copyTarget);
        if (!targetEl) return;
        await copyTextToClipboard(targetEl.textContent.trim());
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = orig;
        }, 1400);
      });
    }

    els.oauthConfigForm.addEventListener("submit", handleSaveConfig);
    els.modalDemoBtn.addEventListener("click", handleDemoClick);
    els.authorizeCtaBtn.addEventListener("click", handleAuthorizeClick);
    els.tryDemoBtn.addEventListener("click", handleDemoClick);
    els.logoutBtn.addEventListener("click", handleLogout);

    els.refreshResourcesBtn.addEventListener("click", loadResources);
    els.retryResourcesBtn.addEventListener("click", loadResources);

    els.autoProvisionToggle.addEventListener("change", () => {
      state.autoProvision = els.autoProvisionToggle.checked;
      els.autoModeStatePill.textContent = state.autoProvision ? "ON" : "OFF";
      els.autoModeStatePill.className = state.autoProvision
        ? "pill pill-emerald"
        : "pill pill-muted";
    });

    els.orgSelect.addEventListener("change", () => {
      state.selectedOrgId = els.orgSelect.value;
    });

    els.projectSelect.addEventListener("change", () => {
      selectProject(els.projectSelect.value, { triggerAuto: state.autoProvision });
    });

    els.saIdInput.addEventListener("input", () => {
      state.saIdTouched = true;
      updateSaValidationUI();
    });

    els.startProvisionBtn.addEventListener("click", startProvisioning);
    els.retryProvisionBtn.addEventListener("click", startProvisioning);

    els.downloadAgainBtn.addEventListener("click", () => {
      if (
        state.downloadedKeyBlob &&
        state.downloadedKeyJobId &&
        state.downloadedKeyJobId === state.currentJobId
      ) {
        const filename =
          state.downloadedKeyFilename ||
          (state.lastJobData && state.lastJobData.key_filename) ||
          "gcp-service-account-key.json";
        saveBlobLocally(state.downloadedKeyBlob, filename);
        openBrandModal({ mode: "download", filename });
        appendLog(
          `Re-saved ${filename} from browser memory (server copy already wiped).`,
          "done"
        );
        return;
      }
      if (state.currentJobId) {
        triggerKeyDownload(
          state.currentJobId,
          state.lastJobData && state.lastJobData.key_filename
        );
      }
    });

    els.copySummaryBtn.addEventListener("click", async () => {
      await copyTextToClipboard(buildSummaryText());
      els.copySummaryBtnText.textContent = "Copied!";
      setTimeout(() => {
        els.copySummaryBtnText.textContent = "Copy Summary";
      }, 1500);
    });
  }

  /* ---------------- Bootstrap ---------------- */
  async function init() {
    cacheElements();
    bindEvents();
    resetPipelineUI();
    const initialInviteCode = handleQueryParams();

    try {
      const [cfg, auth] = await Promise.all([
        apiFetch("/api/config"),
        apiFetch("/api/auth/status"),
        loadHealthStatus()
      ]);
      state.config = { ...state.config, ...cfg };
      state.auth = { ...state.auth, ...auth };
    } catch (err) {
      showGlobalBanner(
        "error",
        "Backend Connection Error",
        `Could not reach local provisioning server: ${err.message}`
      );
    }

    renderConfigStatus();
    void initialInviteCode;
    els.saIdInput.value = makeDefaultSaId(state.config.default_sa_prefix, "");
    updateSaValidationUI();
    renderAuthView();
    openBrandModal({ mode: "welcome" });

    if (state.auth.authenticated) {
      await loadResources();
    } else if (state.config.auth_mode === "firebase") {
      try {
        const fb = await ensureFirebaseApp();
        const redirectResult = await fb.auth().getRedirectResult();
        if (redirectResult && redirectResult.credential) {
          await completeFirebaseBackendLogin(redirectResult);
        }
      } catch (err) {
        if (err && err.message) {
          showGlobalBanner("error", "Google Sign-In Failed", err.message);
        }
      }
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
