import {
  apiFetch,
  b64uToBuf,
  bufToB64u,
  setCsrfToken,
  setTransportErrorHook,
  setUnauthorizedHook,
  type ActiveSessionItem,
  type AiBlueprintResponse,
  type AlertRule,
  type ApiTokenItem,
  type AuthStatus,
  type AuditLogItem,
  type AuditVerifyResult,
  type InvitationItem,
  type IssueEventDetail,
  type IssueSummary,
  type LocalSelfError,
  type LogEventItem,
  type MemberItem,
  type MfaStatus,
  type OrgSecuritySettings,
  type Organization,
  type Project,
  type ProjectFilters,
  type ProjectKeyItem,
  type PublicInvitationInfo,
  type QuarantineItem,
  type ReleaseHealth,
  type SdkMeta,
  type SecurityEventItem,
  type SelfCheckReport,
  type SelfProbeResult,
  type ShieldPolicy,
  type ShieldSummary,
  type RouteStat,
  type TransactionSummary,
  type UptimeMonitor,
  type UserInfo
} from "./api";

type TabId = "issues" | "logs" | "perf" | "routes" | "uptime" | "projects" | "shield" | "selfcheck";
type RouteSortKey = "method" | "path" | "zone" | "count" | "c4xx" | "c5xx" | "rate" | "p50" | "p95" | "issues";
type RoutePeriod = "24h" | "7d" | "30d";
type ShieldSubTab = "anti-rea" | "mfa" | "audit";
type MountedMode = "none" | "loading" | "setup" | "login" | "mfa" | "invite" | "dashboard";

const ALL_TOKEN_SCOPES = [
  "org:read",
  "org:write",
  "org:admin",
  "member:read",
  "member:write",
  "member:admin",
  "project:read",
  "project:write",
  "project:admin",
  "project:releases",
  "event:read",
  "event:write",
  "event:admin",
  "shield:read",
  "shield:write"
];

interface AppStateModel {
  loading: boolean;
  needsSetup: boolean;
  oidcEnabled: boolean;
  oidcName: string;
  user: UserInfo | null;
  orgSlug: string;
  orgs: Organization[];
  tab: TabId;
  shieldSubTab: ShieldSubTab;
  projects: Project[];
  issues: IssueSummary[];
  issueFilterStatus: string;
  issueSearch: string;
  issueCulpritPrefix: string;
  issueRouteLabel: string;
  issueProjectId: number | null;
  issueSort: "date" | "freq" | "new";
  issueTotalHits: number;
  selectedIssue: IssueSummary | null;
  selectedIssueEvent: IssueEventDetail | null;
  logs: LogEventItem[];
  logSearch: string;
  logLevelFilter: string;
  logsHasMore: boolean;
  liveTailOn: boolean;
  liveEntries: LogEventItem[];
  transactions: TransactionSummary[];
  routes: RouteStat[];
  routeProject: string;
  routePeriod: RoutePeriod;
  routeZone: string;
  routeOnlyErrors: boolean;
  routeOnlyNoTest: boolean;
  routeSortKey: RouteSortKey;
  routeSortDir: "asc" | "desc";
  routesLoaded: boolean;
  releases: ReleaseHealth[];
  monitors: UptimeMonitor[];
  alerts: AlertRule[];
  tokens: ApiTokenItem[];
  members: MemberItem[];
  invitations: InvitationItem[];
  lastInviteUrl: string | null;
  shieldEvents: SecurityEventItem[];
  shieldSummary: ShieldSummary;
  shieldQuarantine: QuarantineItem[];
  shieldProjectFilter: number | null;
  mfaStatus: MfaStatus | null;
  totpEnrollData: { secret_b32: string; otpauth_uri: string; qr_svg: string } | null;
  recoveryCodes: string[] | null;
  sessions: ActiveSessionItem[];
  orgSecurity: OrgSecuritySettings;
  auditLogs: AuditLogItem[];
  auditVerify: AuditVerifyResult | null;
  inviteToken: string | null;
  inviteInfo: PublicInvitationInfo | null;
  inviteError: string | null;
  mfaChallenge: { challenge_token: string; methods: string[] } | null;
  mfaMethod: "totp" | "recovery";
  activeProjectKeys: ProjectKeyItem[];
  lastCreatedToken: string | null;
  traceView: Record<string, any> | null;
  themePref: "system" | "light" | "dark";
  selfCheck: SelfCheckReport | null;
  lastProbe: SelfProbeResult | null;
  localSelfErrors: LocalSelfError[];
  probeRunning: boolean;
  sdkMeta: SdkMeta | null;
  connectProjectId: number | null;
  connectStackTab: string;
  connectAiStack: string;
  connectAiCache: Record<string, AiBlueprintResponse>;
  connectOptTunnel: boolean;
  connectOptShield: boolean;
  connectOptFetch: boolean;
  connectOptSri: boolean;
  connectLiveState: "waiting" | "connected";
  connectLiveDetail: string;
  connectSendingTest: boolean;
}

const ISSUES_PAGE_SIZE = 25;
const LOGS_PAGE_SIZE = 50;

function parseInviteTokenFromUrl(): string | null {
  const m = location.pathname.match(/^\/invite\/([A-Za-z0-9_\-]+)$/);
  return m ? m[1] : null;
}

const state: AppStateModel = {
  loading: true,
  needsSetup: false,
  oidcEnabled: false,
  oidcName: "",
  user: null,
  orgSlug: "",
  orgs: [],
  tab: "issues",
  shieldSubTab: "anti-rea",
  projects: [],
  issues: [],
  issueFilterStatus: "unresolved",
  issueSearch: "",
  issueCulpritPrefix: "",
  issueRouteLabel: "",
  issueProjectId: null,
  issueSort: "date",
  issueTotalHits: 0,
  selectedIssue: null,
  selectedIssueEvent: null,
  logs: [],
  logSearch: "",
  logLevelFilter: "",
  logsHasMore: false,
  liveTailOn: false,
  liveEntries: [],
  transactions: [],
  routes: [],
  routeProject: "",
  routePeriod: "24h",
  routeZone: "",
  routeOnlyErrors: false,
  routeOnlyNoTest: false,
  routeSortKey: "c5xx",
  routeSortDir: "desc",
  routesLoaded: false,
  releases: [],
  monitors: [],
  alerts: [],
  tokens: [],
  members: [],
  invitations: [],
  lastInviteUrl: null,
  shieldEvents: [],
  shieldSummary: { events_24h: 0, high_critical_24h: 0, secret_leaks_24h: 0, active_quarantines: 0 },
  shieldQuarantine: [],
  shieldProjectFilter: null,
  mfaStatus: null,
  totpEnrollData: null,
  recoveryCodes: null,
  sessions: [],
  orgSecurity: { scrub_ip_addresses: false, event_throttle_rate: 0, require_mfa_for_admins: false },
  auditLogs: [],
  auditVerify: null,
  inviteToken: parseInviteTokenFromUrl(),
  inviteInfo: null,
  inviteError: null,
  mfaChallenge: null,
  mfaMethod: "totp",
  activeProjectKeys: [],
  lastCreatedToken: null,
  traceView: null,
  themePref: readSavedTheme(),
  selfCheck: null,
  lastProbe: null,
  localSelfErrors: [],
  probeRunning: false,
  sdkMeta: null,
  connectProjectId: null,
  connectStackTab: "ai",
  connectAiStack: "auto",
  connectAiCache: {},
  connectOptTunnel: false,
  connectOptShield: false,
  connectOptFetch: false,
  connectOptSri: true,
  connectLiveState: "waiting",
  connectLiveDetail: "",
  connectSendingTest: false
};

let sseSource: EventSource | null = null;
let connectSse: EventSource | null = null;
let mountedMode: MountedMode = "none";
let localErrSeq = 1;
let toastSeq = 1;
let toastTimer: number | null = null;
let sendingClientError = false;
let lastClientErrSentAt = 0;
let lastClientErrSig = "";

function readSavedTheme(): "system" | "light" | "dark" {
  try {
    const v = localStorage.getItem("bf-color-scheme");
    if (v === "light" || v === "dark") return v;
  } catch {}
  return "system";
}

function applyTheme(pref: "system" | "light" | "dark"): void {
  state.themePref = pref;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", pref === "system" ? "light dark" : pref);
  }
  const themeSel = document.getElementById("theme-select") as HTMLSelectElement | null;
  if (themeSel && themeSel.value !== pref) themeSel.value = pref;
  try {
    if (pref === "system") localStorage.removeItem("bf-color-scheme");
    else localStorage.setItem("bf-color-scheme", pref);
  } catch {}
}

window.addEventListener("storage", (e) => {
  if (e.key === "bf-color-scheme") {
    applyTheme(readSavedTheme());
  }
});

function publicOrigin(): string {
  return (state.sdkMeta?.public_url || location.origin).replace(/\/+$/, "");
}

function formatProjectDsn(proj?: Project | null, fallback = "<KEY>"): string {
  const origin = publicOrigin();
  if (proj?.dsn_public_key) {
    return `${origin.replace("://", `://${proj.dsn_public_key}@`)}/${proj.id}`;
  }
  return fallback === "(no active key)"
    ? fallback
    : `${origin.replace("://", `://${fallback}@`)}/${proj ? proj.id : 1}`;
}

function esc(val: unknown): string {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderDataTable(
  capId: string,
  caption: string,
  headers: string[],
  rowsHtml: string,
  tbodyId?: string
): string {
  const ths = headers.map((h) => `<th>${esc(h)}</th>`).join("");
  return `<div tabindex="0" role="region" aria-labelledby="${capId}" class="table-wrapper"><table class="data-table"><caption id="${capId}" class="hp-field">${esc(caption)}</caption><thead><tr>${ths}</tr></thead><tbody${tbodyId ? ` id="${tbodyId}"` : ""}>${rowsHtml}</tbody></table></div>`;
}

async function copyToClipboard(
  txt: string,
  okMsg = "Copied to clipboard",
  failMsg = "Clipboard permission denied — copy text manually"
): Promise<void> {
  try {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      showToast("Clipboard unavailable — copy text manually");
      return;
    }
    await navigator.clipboard.writeText(txt);
    showToast(okMsg);
  } catch {
    showToast(failMsg);
  }
}

async function openTraceById(tid: string): Promise<void> {
  const res = await apiFetch<any>(
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/traces/${encodeURIComponent(tid)}/`
  );
  if (res.ok && res.data) {
    state.traceView = res.data;
    populateTraceDialog();
    const dlg = document.getElementById("dlg-trace") as HTMLDialogElement | null;
    if (dlg) openDialog(dlg);
  } else {
    showToast(res.error || "Failed loading trace");
  }
}

async function mutateWithReauth<T = any>(
  url: string,
  init: { method?: string; body?: unknown },
  successMsg: string,
  opts: {
    failMsg?: string;
    reload?: boolean;
    refreshSelfCheck?: boolean;
    onSuccess?: (data: T | null) => void;
    onFailure?: () => Promise<void> | void;
  } = {}
): Promise<void> {
  const run = async () => {
    const res = await apiFetch<T>(url, init);
    if (res.reauth_required) {
      openReauthDialog(run, res.code === "mfa_step_up_required");
      return;
    }
    if (!res.ok) {
      showToast(res.error || opts.failMsg || "Operation failed");
      if (opts.onFailure) await opts.onFailure();
      return;
    }
    opts.onSuccess?.(res.data);
    showToast(successMsg);
    if (opts.reload !== false) {
      if (opts.refreshSelfCheck) {
        await Promise.all([loadCurrentTabData(), refreshSelfCheck()]);
      } else {
        await loadCurrentTabData();
      }
      renderMainPane();
    }
  };
  await run();
}

function ensureRoots(): {
  shell: HTMLElement;
  dialogs: HTMLElement;
  toast: HTMLElement;
} | null {
  const app = document.getElementById("app");
  if (!app) return null;
  let shell = document.getElementById("shell-root");
  let dialogs = document.getElementById("dialogs-root");
  let toast = document.getElementById("toast-root");
  if (!shell || !dialogs || !toast) {
    app.innerHTML =
      '<div id="shell-root"></div><div id="dialogs-root"></div><div id="toast-root" aria-live="polite"></div>';
    shell = document.getElementById("shell-root");
    dialogs = document.getElementById("dialogs-root");
    toast = document.getElementById("toast-root");
  }
  if (!shell || !dialogs || !toast) return null;
  return { shell, dialogs, toast };
}

function showToast(msg: string): void {
  const roots = ensureRoots();
  if (!roots) return;
  const seq = ++toastSeq;
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
    toastTimer = null;
  }
  roots.toast.innerHTML = `<div class="toast" popover="manual" role="status">${esc(msg)}</div>`;
  const toastEl = roots.toast.firstElementChild as HTMLElement | null;
  if (toastEl && "showPopover" in toastEl) {
    try {
      (toastEl as any).showPopover();
    } catch {}
  }
  toastTimer = window.setTimeout(() => {
    if (toastSeq === seq) {
      roots.toast.innerHTML = "";
      toastTimer = null;
    }
  }, 3200);
}

function stopConnectSse(): void {
  if (connectSse) {
    connectSse.close();
    connectSse = null;
  }
}

function syncShellInert(): void {
  const shell = document.getElementById("shell-root");
  if (!shell) return;
  const hasOpen = document.querySelectorAll("#dialogs-root dialog[open]").length > 0;
  (shell as HTMLElement & { inert: boolean }).inert = hasOpen;
}

function wireDialogBehavior(dlg: HTMLDialogElement): void {
  if (dlg.dataset.bfWired === "1") return;
  dlg.dataset.bfWired = "1";

  dlg.addEventListener("close", () => {
    dlg.returnValue = "";
    if (dlg.id === "dlg-connect-app") {
      stopConnectSse();
    }
    syncShellInert();
  });

  // Safari fallback alongside declarative closedby="any": require both press and release outside dialog box
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e: PointerEvent): boolean => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dlg.addEventListener("pointerdown", (e) => {
      pressedOutside = outside(e);
    });
    dlg.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e)) {
        dlg.close();
      }
      pressedOutside = false;
    });
  }
}

function openDialog(dlg: HTMLDialogElement): void {
  wireDialogBehavior(dlg);
  if (!dlg.open) {
    dlg.showModal();
  }
  syncShellInert();
}

function closeAllDialogs(): void {
  stopConnectSse();
  document.querySelectorAll<HTMLDialogElement>("#dialogs-root dialog[open]").forEach((d) => {
    try {
      d.close();
    } catch {}
  });
  syncShellInert();
}

async function refreshSdkMeta(): Promise<void> {
  const res = await apiFetch<SdkMeta>("/api/0/sdk-meta/");
  if (res.ok && res.data) {
    state.sdkMeta = res.data;
  }
}

function canManageOrg(): boolean {
  const r = (state.user?.role || "").toLowerCase();
  return r === "owner" || r === "manager" || r === "admin";
}

async function refreshSelfCheck(): Promise<void> {
  if (!state.orgSlug || !state.user || !canManageOrg()) {
    state.selfCheck = null;
    return;
  }
  const res = await apiFetch<SelfCheckReport>(
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/self-check/`
  );
  if (res.ok && res.data) {
    state.selfCheck = res.data;
  }
}

function syncSelfCheckSlots(rerenderMain = true): void {
  if (!state.user) {
    const authSlot = document.getElementById("auth-selfcheck-slot");
    if (authSlot) {
      authSlot.innerHTML = state.localSelfErrors.length
        ? `<div class="selfcheck-strip selfcheck-strip-error" role="status"><strong>Internal app error:</strong> ${esc(state.localSelfErrors[0].message)}</div>`
        : "";
    }
    return;
  }

  const summary = getEffectiveSelfStatus();
  document.querySelectorAll<HTMLElement>("[data-selfcheck-badge]").forEach((badge) => {
    badge.className = `badge badge-${summary.badgeClass}`;
    badge.textContent = summary.badgeText;
  });

  const bannerSlot = document.getElementById("selfcheck-banner-slot");
  if (bannerSlot) {
    bannerSlot.innerHTML = renderSelfCheckBanner();
    document.getElementById("btn-open-selfcheck")?.addEventListener("click", () => {
      void switchTab("selfcheck");
    });
  }

  if (rerenderMain && state.tab === "selfcheck" && mountedMode === "dashboard") {
    renderMainPane();
  }
}

function recordClientSelfError(
  source: string,
  message: string,
  detail?: string,
  severity: "error" | "warn" = "error"
): void {
  const cleanMsg = (message || "Unexpected UI error").slice(0, 240);
  const cleanDetail = detail ? detail.slice(0, 480) : undefined;
  const sig = `${source}|${cleanMsg}`;

  let insertedEntryId: number | null = null;
  if (state.localSelfErrors[0]?.message !== cleanMsg || state.localSelfErrors[0]?.source !== source) {
    insertedEntryId = localErrSeq++;
    state.localSelfErrors.unshift({
      id: insertedEntryId,
      timestamp: new Date().toISOString(),
      source,
      severity,
      component: "spa",
      message: cleanMsg,
      detail: cleanDetail
    });
    if (state.localSelfErrors.length > 32) {
      state.localSelfErrors.length = 32;
    }
    syncSelfCheckSlots();
  }

  const now = Date.now();
  if (
    state.user &&
    state.orgSlug &&
    !sendingClientError &&
    (sig !== lastClientErrSig || now - lastClientErrSentAt >= 5000)
  ) {
    sendingClientError = true;
    lastClientErrSig = sig;
    lastClientErrSentAt = now;
    void apiFetch(
      `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/self-check/client-error/`,
      {
        method: "POST",
        body: {
          message: cleanMsg,
          component: "spa",
          severity,
          detail: cleanDetail
        }
      }
    )
      .then(async (res) => {
        if (res.ok) {
          await refreshSelfCheck();
          if (state.selfCheck && insertedEntryId !== null) {
            state.localSelfErrors = state.localSelfErrors.filter((e) => e.id !== insertedEntryId);
          }
          syncSelfCheckSlots();
        }
      })
      .finally(() => {
        sendingClientError = false;
      });
  }
}

window.addEventListener("error", (ev) => {
  const loc = ev.filename ? `${ev.filename}:${ev.lineno}:${ev.colno}` : undefined;
  recordClientSelfError("window.error", ev.message || "Unhandled JS error", loc);
});

window.addEventListener("unhandledrejection", (ev) => {
  const reason: any = ev.reason;
  const msg = reason?.message ? String(reason.message) : String(reason || "Unhandled Promise rejection");
  const stack = reason?.stack ? String(reason.stack) : undefined;
  recordClientSelfError("unhandledrejection", msg, stack);
});

setTransportErrorHook((info) => {
  recordClientSelfError(
    info.status === 0 ? "network_error" : "api_5xx",
    info.message,
    `endpoint=${info.path} status=${info.status}`
  );
});

function purgeSensitiveClientState(keepSessionOrg = false): void {
  stopLiveTail();
  stopConnectSse();
  state.projects = [];
  state.issues = [];
  state.issueCulpritPrefix = "";
  state.issueRouteLabel = "";
  state.issueProjectId = null;
  state.issueTotalHits = 0;
  state.selectedIssue = null;
  state.selectedIssueEvent = null;
  state.logs = [];
  state.liveEntries = [];
  state.logsHasMore = false;
  state.transactions = [];
  state.routes = [];
  state.routeProject = "";
  state.routesLoaded = false;
  state.releases = [];
  state.monitors = [];
  state.alerts = [];
  state.tokens = [];
  state.members = [];
  state.invitations = [];
  state.lastInviteUrl = null;
  state.lastCreatedToken = null;
  state.shieldEvents = [];
  state.shieldSummary = {
    events_24h: 0,
    high_critical_24h: 0,
    secret_leaks_24h: 0,
    active_quarantines: 0
  };
  state.shieldQuarantine = [];
  state.shieldProjectFilter = null;
  state.auditLogs = [];
  state.auditVerify = null;
  state.activeProjectKeys = [];
  state.traceView = null;
  state.connectAiCache = {};
  if (!keepSessionOrg) {
    state.user = null;
    state.orgSlug = "";
    state.orgs = [];
    state.mfaStatus = null;
    state.totpEnrollData = null;
    state.recoveryCodes = null;
    state.sessions = [];
    state.orgSecurity = {
      scrub_ip_addresses: false,
      event_throttle_rate: 0,
      require_mfa_for_admins: false
    };
    state.mfaChallenge = null;
    state.selfCheck = null;
    state.lastProbe = null;
    state.connectProjectId = null;
    setCsrfToken("");
  }
  try {
    sessionStorage.clear();
  } catch {}
}

setUnauthorizedHook(() => {
  if (!state.user) return;
  purgeSensitiveClientState(false);
  closeAllDialogs();
  render();
});

async function boot(): Promise<void> {
  if (state.inviteToken) {
    const [invRes, me] = await Promise.all([
      apiFetch<PublicInvitationInfo>(
        `/api/auth/invites/${encodeURIComponent(state.inviteToken)}`
      ),
      apiFetch<any>("/api/auth/me")
    ]);
    if (me.ok && me.data) {
      state.user = me.data.user;
      setCsrfToken(me.data.csrf_token || "");
    }
    if (invRes.ok && invRes.data) {
      state.inviteInfo = invRes.data;
      state.inviteError = null;
    } else {
      state.inviteInfo = null;
      state.inviteError = invRes.error || "Invalid or expired invitation";
    }
    state.loading = false;
    render();
    return;
  }

  const me = await apiFetch<any>("/api/auth/me");
  if (me.ok && me.data) {
    state.needsSetup = false;
    state.user = me.data.user;
    state.orgs = me.data.organizations || [];
    const preferredExists = state.orgs.some((o) => o.slug === state.orgSlug);
    if (!preferredExists) {
      state.orgSlug = me.data.organization_slug || state.orgs[0]?.slug || "";
    }
    setCsrfToken(me.data.csrf_token || "");
    state.loading = false;
    await Promise.all([loadCurrentTabData(), refreshSelfCheck(), refreshSdkMeta()]);
    render();
    return;
  }
  const st = await apiFetch<AuthStatus>("/api/auth/status");
  state.needsSetup = Boolean(st.data?.needs_setup);
  state.oidcEnabled = Boolean(st.data?.oidc_enabled);
  state.oidcName = st.data?.oidc_name || "";
  state.loading = false;
  render();
}

async function fetchIssuesPage(append: boolean): Promise<void> {
  const qParts: string[] = [];
  if (state.issueFilterStatus) qParts.push(`is:${state.issueFilterStatus}`);
  if (state.issueSearch.trim()) qParts.push(state.issueSearch.trim());
  const offset = append ? state.issues.length : 0;
  const params = new URLSearchParams({
    query: qParts.join(" "),
    sort: state.issueSort,
    limit: String(ISSUES_PAGE_SIZE),
    offset: String(offset)
  });
  if (state.issueCulpritPrefix) {
    params.set("culprit_prefix", state.issueCulpritPrefix);
    if (state.issueProjectId !== null) params.set("project", String(state.issueProjectId));
  }
  const res = await apiFetch<IssueSummary[]>(
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/issues/?${params.toString()}`
  );
  if (res.ok && res.data) {
    if (append) {
      const seen = new Set(state.issues.map((i) => i.id));
      for (const item of res.data) {
        if (!seen.has(item.id)) state.issues.push(item);
      }
    } else {
      state.issues = res.data;
    }
    state.issueTotalHits = res.hits ?? state.issues.length;
  }
}

async function fetchLogsPage(append: boolean): Promise<void> {
  const params = new URLSearchParams();
  if (state.logLevelFilter) params.set("level", state.logLevelFilter);
  if (state.logSearch.trim()) params.set("query", state.logSearch.trim());
  params.set("limit", String(LOGS_PAGE_SIZE));
  if (append && state.logs.length > 0) {
    params.set("cursor", state.logs[state.logs.length - 1].id);
  }
  const res = await apiFetch<LogEventItem[]>(
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/logs/?${params.toString()}`
  );
  if (res.ok && res.data) {
    if (append) {
      const seen = new Set(state.logs.map((l) => l.id));
      for (const item of res.data) {
        if (!seen.has(item.id)) state.logs.push(item);
      }
    } else {
      state.logs = res.data;
    }
    state.logsHasMore = res.data.length === LOGS_PAGE_SIZE;
  }
}

let routesFetchSeq = 0;

async function fetchRoutes(): Promise<void> {
  const seq = ++routesFetchSeq;
  if (!state.projects.some((p) => p.slug === state.routeProject)) {
    state.routeProject = state.projects[0]?.slug || "";
  }
  if (!state.routeProject) {
    state.routes = [];
    state.routesLoaded = true;
    return;
  }
  const params = new URLSearchParams({ project: state.routeProject, statsPeriod: state.routePeriod });
  const res = await apiFetch<RouteStat[]>(
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/routes/?${params.toString()}`
  );
  // A newer request started while this one was in flight: drop the stale answer.
  if (seq !== routesFetchSeq) return;
  state.routes = res.ok && res.data ? res.data : [];
  state.routesLoaded = true;
  if (!res.ok) showToast(res.error || "Failed loading routes");
}

async function loadCurrentTabData(): Promise<void> {
  if (!state.orgSlug) return;
  const [projRes] = await Promise.all([
    apiFetch<Project[]>(
      `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/projects/`
    ),
    state.sdkMeta ? Promise.resolve() : refreshSdkMeta()
  ]);
  if (projRes.ok && projRes.data) state.projects = projRes.data;

  if (state.tab === "issues") {
    await fetchIssuesPage(false);
  } else if (state.tab === "logs") {
    await fetchLogsPage(false);
  } else if (state.tab === "perf") {
    const [txRes, relRes] = await Promise.all([
      apiFetch<TransactionSummary[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/transactions/`),
      apiFetch<ReleaseHealth[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/releases/`)
    ]);
    if (txRes.ok && txRes.data) state.transactions = txRes.data;
    if (relRes.ok && relRes.data) state.releases = relRes.data;
  } else if (state.tab === "routes") {
    await fetchRoutes();
  } else if (state.tab === "uptime") {
    const [monRes, alRes] = await Promise.all([
      apiFetch<UptimeMonitor[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/monitors/`),
      apiFetch<AlertRule[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/alerts/`)
    ]);
    if (monRes.ok && monRes.data) state.monitors = monRes.data;
    if (alRes.ok && alRes.data) state.alerts = alRes.data;
  } else if (state.tab === "projects") {
    if (canManageOrg()) {
      const [tokRes, memRes, invRes] = await Promise.all([
        apiFetch<ApiTokenItem[]>(`/api/0/api-tokens/`),
        apiFetch<MemberItem[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/members/`),
        apiFetch<InvitationItem[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/invitations/`)
      ]);
      if (tokRes.ok && tokRes.data) state.tokens = tokRes.data;
      if (memRes.ok && memRes.data) state.members = memRes.data;
      if (invRes.ok && invRes.data) state.invitations = invRes.data;
    } else {
      state.tokens = [];
      state.members = [];
      state.invitations = [];
    }
  } else if (state.tab === "shield") {
    if (state.shieldSubTab === "anti-rea") {
      const q = state.shieldProjectFilter ? `?project_id=${state.shieldProjectFilter}` : "";
      const [evRes, qRes] = await Promise.all([
        apiFetch<{ summary: ShieldSummary; events: SecurityEventItem[] }>(
          `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/shield/events/${q}`
        ),
        apiFetch<QuarantineItem[]>(
          `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/shield/quarantine/${q}`
        )
      ]);
      if (evRes.ok && evRes.data) {
        state.shieldEvents = evRes.data.events || [];
        state.shieldSummary = evRes.data.summary || state.shieldSummary;
      }
      if (qRes.ok && qRes.data) state.shieldQuarantine = qRes.data;
    } else if (state.shieldSubTab === "mfa") {
      const [mfaRes, sessRes] = await Promise.all([
        apiFetch<MfaStatus>("/api/auth/mfa/status"),
        apiFetch<ActiveSessionItem[]>("/api/auth/sessions")
      ]);
      if (mfaRes.ok && mfaRes.data) state.mfaStatus = mfaRes.data;
      if (sessRes.ok && sessRes.data) state.sessions = sessRes.data;
    } else if (state.shieldSubTab === "audit") {
      if (canManageOrg()) {
        const [secRes, audRes, verRes] = await Promise.all([
          apiFetch<OrgSecuritySettings>(
            `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/security-settings/`
          ),
          apiFetch<AuditLogItem[]>(
            `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/audit-logs/?limit=50`
          ),
          apiFetch<AuditVerifyResult>(
            `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/audit-logs/verify/`
          )
        ]);
        if (secRes.ok && secRes.data) state.orgSecurity = secRes.data;
        if (audRes.ok && audRes.data) state.auditLogs = audRes.data;
        if (verRes.ok && verRes.data) state.auditVerify = verRes.data;
      } else {
        state.auditLogs = [];
        state.auditVerify = null;
      }
    }
  } else if (state.tab === "selfcheck") {
    await refreshSelfCheck();
  }
}

async function switchTab(target: TabId): Promise<void> {
  if (target !== "logs") stopLiveTail();
  state.tab = target;
  await loadCurrentTabData();
  render();
}

async function switchOrganization(slug: string): Promise<void> {
  if (!slug || slug === state.orgSlug) return;
  closeAllDialogs();
  purgeSensitiveClientState(true);
  state.orgSlug = slug;
  await Promise.all([loadCurrentTabData(), refreshSelfCheck()]);
  render();
}

function stopLiveTail(): void {
  if (sseSource) {
    sseSource.close();
    sseSource = null;
  }
  state.liveTailOn = false;
}

function renderLogRowsHtml(items: LogEventItem[]): string {
  return items.length
    ? items
        .map(
          (l) => `
          <tr>
            <th scope="row" class="mono tabular">${esc(l.timestamp.slice(11, 23))}</th>
            <td data-label="Level"><span class="badge badge-${esc(l.level)}">${esc(l.level)}</span></td>
            <td data-label="Service" class="mono">${esc(l.service || "-")}</td>
            <td data-label="Body" class="mono">${esc(l.body)}</td>
            <td data-label="Trace" class="mono">
              ${
                l.traceID
                  ? `<button type="button" class="row-trigger" data-open-trace="${esc(l.traceID)}">${esc(l.traceID.slice(0, 12))}...</button>`
                  : "-"
              }
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No structured logs yet. Post to Sentry Envelope (type=log) or OTLP /v1/logs.</td></tr>`;
}

function updateLiveTailDomInPlace(): void {
  const tbody = document.getElementById("logs-tbody");
  if (!tbody) return;
  const items = state.liveTailOn ? state.liveEntries : state.logs;
  tbody.innerHTML = renderLogRowsHtml(items);
  const toggleBtn = document.getElementById("btn-toggle-live");
  if (toggleBtn) {
    toggleBtn.textContent = state.liveTailOn ? "Pause Live Tail" : "Start Live Tail (SSE)";
  }
  const pager = document.getElementById("logs-pager-row");
  if (pager) {
    pager.classList.toggle("is-hidden", state.liveTailOn || !state.logsHasMore);
  }
}

function toggleLiveTail(): void {
  if (state.liveTailOn) {
    stopLiveTail();
    updateLiveTailDomInPlace();
    return;
  }
  state.liveTailOn = true;
  const params = new URLSearchParams();
  if (state.logLevelFilter) params.set("level", state.logLevelFilter);
  if (state.logSearch.trim()) params.set("query", state.logSearch.trim());
  const url = `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/logs/stream?${params.toString()}`;
  sseSource = new EventSource(url);
  const onMsg = (ev: MessageEvent) => {
    try {
      const parsed = JSON.parse(ev.data);
      state.liveEntries.unshift({
        id: String(parsed.timestamp_ms),
        timestamp: new Date(parsed.timestamp_ms).toISOString(),
        level: parsed.level || "info",
        body: parsed.title_or_body || "",
        service: parsed.service || "",
        environment: parsed.environment || "",
        host: "",
        traceID: parsed.trace_id || null,
        spanID: null,
        data: parsed.payload || {},
        projectId: parsed.project_id || 0
      });
      if (state.liveEntries.length > 80) state.liveEntries.length = 80;
      if (state.tab === "logs" && state.liveTailOn) {
        updateLiveTailDomInPlace();
      }
    } catch {}
  };
  sseSource.addEventListener("log", onMsg);
  sseSource.addEventListener("issue", onMsg);
  sseSource.addEventListener("error", () => {
    stopLiveTail();
    updateLiveTailDomInPlace();
  });
  updateLiveTailDomInPlace();
}

function renderAuthScreen(): string {
  const errBanner = state.localSelfErrors.length
    ? `<div class="selfcheck-strip selfcheck-strip-error" role="status"><strong>Internal app error:</strong> ${esc(state.localSelfErrors[0].message)}</div>`
    : "";

  if (state.inviteToken) {
    if (!state.inviteInfo) {
      return `
      <main class="auth-wrap">
        <section class="card auth-card stack-col">
          <div class="brand-row"><div class="brand-title"><span class="brand-mark">BF</span> Organization Invitation</div></div>
          <p class="badge badge-error">${esc(state.inviteError || "Invalid or expired invitation")}</p>
          <button type="button" id="btn-invite-home">Back to Sign In</button>
        </section>
      </main>
      <div id="auth-selfcheck-slot">${errBanner}</div>`;
    }
    const info = state.inviteInfo;
    const isSignedInInvitee = Boolean(
      state.user && state.user.email.toLowerCase() === info.email.toLowerCase()
    );
    const reqAttr = isSignedInInvitee ? "" : "required";
    return `
      <main class="auth-wrap">
        <section class="card auth-card stack-col">
          <div class="brand-row"><div class="brand-title"><span class="brand-mark">BF</span> Accept Invitation</div></div>
          <p>You were invited to join <strong>${esc(info.organization_name)}</strong> (${esc(info.role)}) with email <span class="mono">${esc(info.email)}</span>.</p>
          ${
            isSignedInInvitee
              ? `<p class="muted">You are already signed in as ${esc(state.user!.email)}. Click Accept below to join directly without changing your password.</p>`
              : ""
          }
          <form id="invite-accept-form" class="stack-col">
            <div class="hp-field" aria-hidden="true">
              <label for="inv-website">Website</label>
              <input id="inv-website" name="website" tabindex="-1" autocomplete="off">
            </div>
            <label for="inv-name">Full Name${isSignedInInvitee ? " (optional)" : ""}
              <input id="inv-name" name="name" type="text" ${reqAttr} autocomplete="name" enterkeyhint="next" value="${esc(isSignedInInvitee ? state.user!.name : "")}" autofocus>
            </label>
            <label for="inv-password">${isSignedInInvitee ? "New Password (optional — leave blank to keep current)" : "New Password (min 10 chars)"}
              <input id="inv-password" name="password" type="password" ${reqAttr} ${isSignedInInvitee ? "" : 'minlength="10"'} autocomplete="new-password" enterkeyhint="done">
            </label>
            <div class="cta-dock">
              <button type="submit" data-primary-cta="true">Accept Invitation &amp; Sign In</button>
            </div>
          </form>
        </section>
      </main>
      <div id="auth-selfcheck-slot">${errBanner}</div>`;
  }

  if (state.needsSetup) {
    return `
      <main class="auth-wrap">
        <section class="card auth-card">
          <div class="brand-row">
            <div class="brand-title"><span class="brand-mark">BF</span> Bug-Finder Setup</div>
          </div>
          <p>Create your first organization, owner account, and default project DSN.</p>
          <form id="setup-form" class="stack-col">
            <div class="hp-field" aria-hidden="true">
              <label for="setup-website">Website</label>
              <input id="setup-website" name="website" tabindex="-1" autocomplete="off">
            </div>
            <label for="setup-org-name">Organization Name
              <input id="setup-org-name" name="org_name" type="text" required autocomplete="organization" enterkeyhint="next" value="Acme Engineering">
            </label>
            <label for="setup-org-slug">Organization Slug
              <input id="setup-org-slug" name="org_slug" type="text" required pattern="[a-z0-9_\\-]{2,40}" autocomplete="off" spellcheck="false" enterkeyhint="next" value="acme">
            </label>
            <label for="setup-name">Your Name
              <input id="setup-name" name="name" type="text" required autocomplete="name" enterkeyhint="next" value="Owner">
            </label>
            <label for="setup-email">Email
              <input id="setup-email" name="email" type="email" required autocomplete="email" spellcheck="false" enterkeyhint="next" placeholder="you@company.com">
            </label>
            <label for="setup-password">Password (min 10 chars)
              <input id="setup-password" name="password" type="password" required minlength="10" autocomplete="new-password" enterkeyhint="next">
            </label>
            <label for="setup-project-name">First Project Name
              <input id="setup-project-name" name="project_name" type="text" required autocomplete="off" enterkeyhint="done" value="Main App">
            </label>
            <div class="cta-dock">
              <button type="submit" data-primary-cta="true">Complete Setup</button>
            </div>
          </form>
        </section>
      </main>
      <div id="auth-selfcheck-slot">${errBanner}</div>`;
  }

  if (state.mfaChallenge) {
    const methods = state.mfaChallenge.methods || [];
    const hasTotp = methods.includes("totp");
    const hasPasskey = methods.includes("passkey");
    const isRecovery = state.mfaMethod === "recovery" || !hasTotp;
    return `
      <main class="auth-wrap">
        <section class="card auth-card stack-col">
          <div class="brand-row">
            <div class="brand-title"><span class="brand-mark">BF</span> Two-Factor Verification (2FA)</div>
          </div>
          <p>Confirm your identity using your TOTP authenticator, a recovery code, or a Passkey.</p>
          ${
            hasTotp
              ? `<div class="subtabs" role="tablist">
                  <button type="button" class="subtab-btn" role="tab" aria-selected="${!isRecovery ? "true" : "false"}" id="btn-mfa-tab-totp">2FA Code (6 digits)</button>
                  <button type="button" class="subtab-btn" role="tab" aria-selected="${isRecovery ? "true" : "false"}" id="btn-mfa-tab-rec">Recovery Code</button>
                </div>`
              : ""
          }
          <form id="mfa-verify-form" class="stack-col">
            ${
              !isRecovery
                ? `<label for="mfa-code-input">TOTP Code (6 digits)
                    <input id="mfa-code-input" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" required autocomplete="one-time-code" placeholder="123456" autofocus>
                  </label>`
                : `<label for="mfa-rec-input">Recovery Code
                    <input id="mfa-rec-input" name="recovery_code" type="text" pattern="[A-Za-z0-9\\-]{10,12}" required autocomplete="off" placeholder="XXXXX-XXXXX" autofocus>
                  </label>`
            }
            <div class="cta-dock">
              <button type="submit" data-primary-cta="true">Verify &amp; Sign In</button>
            </div>
          </form>
          ${
            hasPasskey
              ? `<button type="button" id="btn-mfa-passkey">Verify with Passkey (FIDO2)</button>`
              : ""
          }
          <button type="button" id="btn-mfa-cancel">Back to Sign In</button>
        </section>
      </main>
      <div id="auth-selfcheck-slot">${errBanner}</div>`;
  }

  return `
    <main class="auth-wrap">
      <section class="card auth-card stack-col">
        <div class="brand-row">
          <div class="brand-title"><span class="brand-mark">BF</span> Bug-Finder</div>
        </div>
        <p>Sign in to monitor errors, structured logs, traces, and heartbeats.</p>
        <form id="login-form" class="stack-col">
          <div class="hp-field" aria-hidden="true">
            <label for="login-website">Website</label>
            <input id="login-website" name="website" tabindex="-1" autocomplete="off">
          </div>
          <label for="login-email">Email
            <input id="login-email" name="email" type="email" required autocomplete="username" spellcheck="false" enterkeyhint="next">
          </label>
          <label for="login-password">Password
            <input id="login-password" name="password" type="password" required autocomplete="current-password" enterkeyhint="done">
          </label>
          <div class="cta-dock">
            <button type="submit" data-primary-cta="true">Sign In</button>
          </div>
        </form>
        <div class="divider-row">or</div>
        <button type="button" id="btn-passkey-login">Sign in with Passkey</button>
        ${
          state.oidcEnabled
            ? `<a class="nav-link" href="/api/auth/oidc/login">Sign in with ${esc(state.oidcName || "SSO")}</a>`
            : ""
        }
      </section>
    </main>
    <div id="auth-selfcheck-slot">${errBanner}</div>`;
}

function renderIssuesTab(): string {
  const unresolvedCount = state.issues.filter((i) => i.status === "unresolved").length;
  const totalEvents = state.issues.reduce((acc, i) => acc + i.count, 0);
  const regressions = state.issues.filter((i) => i.is_regression).length;
  const totalLabel = Math.max(state.issueTotalHits, state.issues.length);

  const rowsHtml = state.issues.length
    ? state.issues
        .map(
          (it) => `
          <tr>
            <th scope="row">
              <button type="button" class="row-trigger" data-open-issue="${it.id}">
                <span class="mono">${esc(it.shortId)}</span> &mdash; ${esc(it.title)}
              </button>
              <div class="mono">${esc(it.culprit || "-")} &middot; ${esc(it.environment)}</div>
            </th>
            <td data-label="Level"><span class="badge badge-${esc(it.level)}">${esc(it.level)}</span></td>
            <td data-label="Status">
              <span class="badge badge-${esc(it.status)}">${esc(it.status)}</span>
              ${it.is_regression ? '<span class="badge badge-error">regression</span>' : ""}
            </td>
            <td data-label="Events" class="tabular">${it.count}</td>
            <td data-label="Users" class="tabular">${it.userCount}</td>
            <td data-label="Last Seen" class="tabular">${esc(it.lastSeen.slice(0, 19).replace("T", " "))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6"><div class="row-gap"><span>No issues matching filter.</span>${
        state.projects.length
          ? `<button type="button" id="btn-empty-connect-app">1-Click Connect App</button>`
          : `<button type="button" id="btn-empty-go-projects">Create Project First</button>`
      }</div></td></tr>`;

  return `
    <div class="page-header">
      <h1 class="page-title">Issues Inbox</h1>
      <div class="row-gap">
        <a class="nav-link" href="/api/0/organizations/${encodeURIComponent(state.orgSlug)}/issues/export.csv" download="issues.csv">Export CSV</a>
        <div class="cta-dock">
          <button type="button" id="btn-refresh-issues" data-primary-cta="true">Refresh Issues</button>
        </div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="card"><div class="kpi-label">Loaded / Total</div><div class="kpi-value tabular">${state.issues.length} / ${totalLabel}</div></div>
      <div class="card"><div class="kpi-label">Unresolved</div><div class="kpi-value tabular">${unresolvedCount}</div></div>
      <div class="card"><div class="kpi-label">Regressions</div><div class="kpi-value tabular">${regressions}</div></div>
      <div class="card"><div class="kpi-label">Events Counted</div><div class="kpi-value tabular">${totalEvents}</div></div>
    </div>

    <div class="toolbar">
      <input id="issue-search-input" name="issue_search" class="search-box" type="search" aria-label="Search issues" autocomplete="off" placeholder="Search issues (FTS)..." value="${esc(state.issueSearch)}">
      <select id="issue-sort-select" name="issue_sort" aria-label="Sort issues">
        <option value="date" ${state.issueSort === "date" ? "selected" : ""}>Sort: Last Seen</option>
        <option value="freq" ${state.issueSort === "freq" ? "selected" : ""}>Sort: Most Frequent</option>
        <option value="new" ${state.issueSort === "new" ? "selected" : ""}>Sort: Newest</option>
      </select>
      <button type="button" id="btn-open-issue-filters">Filters (${esc(state.issueFilterStatus || "all")})</button>
    </div>

    ${
      state.issueCulpritPrefix
        ? `<div class="toolbar"><span class="mono">Route filter: ${esc(state.issueRouteLabel)}</span><button type="button" id="btn-clear-route-filter">Clear route filter</button></div>`
        : ""
    }

    ${renderDataTable("issues-cap", "Issues table", ["Issue", "Level", "Status", "Events", "Users", "Last Seen"], rowsHtml)}

    <div class="pager-row">
      <span class="mono">Showing ${state.issues.length} of ${totalLabel} issues</span>
      ${
        state.issues.length < state.issueTotalHits
          ? `<button type="button" id="btn-load-more-issues">Load More</button>`
          : ""
      }
    </div>`;
}

function renderLogsTab(): string {
  const items = state.liveTailOn ? state.liveEntries : state.logs;
  const rowsHtml = renderLogRowsHtml(items);
  const showMore = !state.liveTailOn && state.logsHasMore && state.logs.length > 0;

  return `
    <div class="page-header">
      <h1 class="page-title">Structured Logs &amp; Live Tail</h1>
      <div class="cta-dock">
        <button type="button" id="btn-toggle-live" data-primary-cta="true">${state.liveTailOn ? "Pause Live Tail" : "Start Live Tail (SSE)"}</button>
      </div>
    </div>

    <div class="toolbar">
      <input id="log-search-input" name="log_search" class="search-box" type="search" aria-label="Search structured logs" autocomplete="off" placeholder="Full-text search log bodies..." value="${esc(state.logSearch)}">
      <select id="log-level-select" name="log_level" aria-label="Log level filter">
        <option value="" ${state.logLevelFilter === "" ? "selected" : ""}>All levels</option>
        <option value="trace" ${state.logLevelFilter === "trace" ? "selected" : ""}>trace</option>
        <option value="debug" ${state.logLevelFilter === "debug" ? "selected" : ""}>debug</option>
        <option value="info" ${state.logLevelFilter === "info" ? "selected" : ""}>info</option>
        <option value="warn" ${state.logLevelFilter === "warn" ? "selected" : ""}>warn</option>
        <option value="error" ${state.logLevelFilter === "error" ? "selected" : ""}>error</option>
        <option value="fatal" ${state.logLevelFilter === "fatal" ? "selected" : ""}>fatal</option>
      </select>
      <button type="button" id="btn-search-logs">Search</button>
    </div>

    ${renderDataTable("logs-cap", "Structured logs stream", ["Time", "Level", "Service", "Message Body", "Trace ID"], rowsHtml, "logs-tbody")}

    <div id="logs-pager-row" class="pager-row ${showMore ? "" : "is-hidden"}">
      <span class="mono">Loaded ${state.logs.length} logs</span>
      <button type="button" id="btn-load-more-logs">Load More</button>
    </div>`;
}

function renderPerfTab(): string {
  const txRows = state.transactions.length
    ? state.transactions
        .map(
          (t) => `
          <tr>
            <th scope="row">${esc(t.name)} <div class="mono">${esc(t.op)}</div></th>
            <td data-label="Count" class="tabular">${t.count}</td>
            <td data-label="Errors" class="tabular">${t.error_count}</td>
            <td data-label="p50 (ms)" class="tabular">${t.p50_ms} ms</td>
            <td data-label="p95 (ms)" class="tabular">${t.p95_ms} ms</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No transactions ingested yet.</td></tr>`;

  const relRows = state.releases.length
    ? state.releases
        .map(
          (r) => `
          <tr>
            <th scope="row" class="mono">${esc(r.version)}</th>
            <td data-label="Crash-Free" class="tabular">${r.crash_free_rate}%</td>
            <td data-label="Healthy" class="tabular">${r.healthy_sessions}</td>
            <td data-label="Crashed" class="tabular">${r.crashed_sessions}</td>
            <td data-label="New Issues" class="tabular">${r.issue_count}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No release sessions recorded yet.</td></tr>`;

  return `
    <div class="page-header">
      <h1 class="page-title">Performance &amp; Release Health</h1>
      <div class="cta-dock">
        <button type="button" id="btn-refresh-perf" data-primary-cta="true">Refresh Metrics</button>
      </div>
    </div>

    <div class="stack-col">
      <section class="card">
        <h2>Transactions (p50 / p95)</h2>
        ${renderDataTable("tx-cap", "Transactions", ["Transaction", "Count", "Errors", "p50", "p95"], txRows)}
      </section>

      <section class="card">
        <h2>Release Health (Crash-Free Sessions)</h2>
        ${renderDataTable("rel-cap", "Releases", ["Release", "Crash-Free %", "Healthy", "Crashed", "New Issues"], relRows)}
      </section>
    </div>`;
}

function routeSortValue(r: RouteStat, key: RouteSortKey): number | string {
  switch (key) {
    case "method":
      return r.method;
    case "path":
      return r.path;
    case "zone":
      return r.zone;
    case "count":
      return r.count;
    case "c4xx":
      return r.c4xx;
    case "c5xx":
      return r.c5xx;
    case "rate":
      return r.error_rate_5xx;
    case "p50":
      return r.p50_ms ?? -1;
    case "p95":
      return r.p95_ms ?? -1;
    case "issues":
      return r.open_issues;
  }
}

function visibleRoutes(): RouteStat[] {
  const dir = state.routeSortDir === "asc" ? 1 : -1;
  const key = state.routeSortKey;
  return state.routes
    .filter((r) => !state.routeZone || r.zone === state.routeZone)
    .filter((r) => !state.routeOnlyErrors || r.c5xx > 0 || r.c4xx > 0 || r.open_issues > 0)
    .filter((r) => !state.routeOnlyNoTest || r.no_test)
    .slice()
    .sort((a, b) => {
      const va = routeSortValue(a, key);
      const vb = routeSortValue(b, key);
      if (va < vb) return -1 * dir;
      if (va > vb) return 1 * dir;
      return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
    });
}

function routeSortHeader(key: RouteSortKey, label: string): string {
  const active = state.routeSortKey === key;
  const aria = active ? (state.routeSortDir === "asc" ? "ascending" : "descending") : "none";
  const arrow = active ? (state.routeSortDir === "asc" ? " ▲" : " ▼") : "";
  return `<th scope="col" aria-sort="${aria}"><button type="button" class="row-trigger" data-route-sort="${key}">${esc(label)}${arrow}</button></th>`;
}

function renderRoutesTab(): string {
  const zones = Array.from(new Set(state.routes.map((r) => r.zone).filter((z) => z))).sort();
  const rows = visibleRoutes();
  // KPIs describe the inventory only; the synthetic "* UNMATCHED" row is excluded.
  const inventoryRoutes = state.routes.filter((r) => r.method !== "*");
  const totalCount = inventoryRoutes.reduce((a, r) => a + r.count, 0);
  const total5xx = inventoryRoutes.reduce((a, r) => a + r.c5xx, 0);
  const noTestCount = inventoryRoutes.filter((r) => r.no_test).length;
  const projectOptions = state.projects
    .map(
      (p) =>
        `<option value="${esc(p.slug)}" ${p.slug === state.routeProject ? "selected" : ""}>${esc(p.name)}</option>`
    )
    .join("");
  const zoneOptions = [`<option value="">All zones</option>`]
    .concat(
      zones.map((z) => `<option value="${esc(z)}" ${z === state.routeZone ? "selected" : ""}>${esc(z)}</option>`)
    )
    .join("");
  const periodOptions = (["24h", "7d", "30d"] as RoutePeriod[])
    .map((p) => `<option value="${p}" ${p === state.routePeriod ? "selected" : ""}>Last ${p}</option>`)
    .join("");

  const fmtMs = (v: number | null, over = false) => (v === null ? "-" : `${over ? "&gt;" : ""}${v} ms`);
  const bodyRows = rows.length
    ? rows
        .map((r) => {
          const pct = r.count > 0 ? `${(r.error_rate_5xx * 100).toFixed(2)}%` : "-";
          const issueCell =
            r.open_issues > 0
              ? `<button type="button" class="row-trigger" data-route-issues="${esc(`${r.method} ${r.path}`)}" aria-label="Show ${r.open_issues} open issues for ${esc(r.method)} ${esc(r.path)}">${r.open_issues}</button>`
              : "0";
          return `
          <tr>
            <td data-label="Method" class="mono">${esc(r.method)}</td>
            <th scope="row" class="mono">${esc(r.path)}</th>
            <td data-label="Zone">${esc(r.zone || "-")}${
              r.no_test ? ` <span class="badge badge-warn">no test</span>` : ""
            }</td>
            <td data-label="Requests" class="tabular">${r.count}</td>
            <td data-label="4xx" class="tabular">${r.c4xx}</td>
            <td data-label="5xx" class="tabular">${r.c5xx}</td>
            <td data-label="% 5xx" class="tabular">${pct}</td>
            <td data-label="p50" class="tabular">${fmtMs(r.p50_ms, r.p50_over)}</td>
            <td data-label="p95" class="tabular">${fmtMs(r.p95_ms, r.p95_over)}</td>
            <td data-label="Open issues" class="tabular">${issueCell}</td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="10">${
        state.routesLoaded
          ? state.routes.length
            ? "No routes match the current filters."
            : "No route inventory for this project yet. Push it with PUT /api/0/projects/&lt;org&gt;/&lt;project&gt;/routes/."
          : "Loading routes..."
      }</td></tr>`;

  const thead = [
    routeSortHeader("method", "Method"),
    routeSortHeader("path", "Route"),
    routeSortHeader("zone", "Zone"),
    routeSortHeader("count", "Requests"),
    routeSortHeader("c4xx", "4xx"),
    routeSortHeader("c5xx", "5xx"),
    routeSortHeader("rate", "% 5xx"),
    routeSortHeader("p50", "p50"),
    routeSortHeader("p95", "p95"),
    routeSortHeader("issues", "Open issues")
  ].join("");

  return `
    <div class="page-header">
      <h1 class="page-title">Routes</h1>
      <div class="cta-dock">
        <button type="button" id="btn-refresh-routes" data-primary-cta="true">Refresh Routes</button>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="card"><div class="kpi-label">Routes in inventory</div><div class="kpi-value tabular">${inventoryRoutes.length}</div></div>
      <div class="card"><div class="kpi-label">Requests</div><div class="kpi-value tabular">${totalCount}</div></div>
      <div class="card"><div class="kpi-label">5xx responses</div><div class="kpi-value tabular">${total5xx}</div></div>
      <div class="card"><div class="kpi-label">Without tests</div><div class="kpi-value tabular">${noTestCount}</div></div>
    </div>

    <div class="toolbar">
      <select id="route-project-select" name="route_project" aria-label="Project">${projectOptions}</select>
      <select id="route-period-select" name="route_period" aria-label="Period">${periodOptions}</select>
      <select id="route-zone-select" name="route_zone" aria-label="Zone">${zoneOptions}</select>
      <label class="row-gap"><input type="checkbox" id="route-only-errors" name="route_only_errors" ${state.routeOnlyErrors ? "checked" : ""}> Only with errors</label>
      <label class="row-gap"><input type="checkbox" id="route-only-notest" name="route_only_notest" ${state.routeOnlyNoTest ? "checked" : ""}> Only without tests</label>
    </div>

    <div tabindex="0" role="region" aria-labelledby="routes-cap" class="table-wrapper"><table class="data-table"><caption id="routes-cap" class="hp-field">Routes table</caption><thead><tr>${thead}</tr></thead><tbody>${bodyRows}</tbody></table></div>
    <div class="pager-row"><span class="mono">Showing ${rows.length} of ${state.routes.length} routes</span></div>`;
}

function renderUptimeTab(): string {
  const monRows = state.monitors.length
    ? state.monitors
        .map(
          (m) => `
          <tr>
            <th scope="row">${esc(m.name)}</th>
            <td data-label="Status"><span class="badge badge-${esc(m.status)}">${esc(m.status)}</span></td>
            <td data-label="Interval" class="tabular">${m.expected_interval_sec}s</td>
            <td data-label="Heartbeat Endpoint" class="mono">/api/0/organizations/${esc(state.orgSlug)}/heartbeat_check/${esc(m.uuid)}/</td>
            <td data-label="Actions">
              <div class="row-gap">
                <button type="button" data-ping-monitor="${esc(m.uuid)}">Ping Now</button>
                <button type="button" class="btn-danger" data-del-monitor="${m.id}">Delete</button>
              </div>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No uptime heartbeat monitors configured.</td></tr>`;

  const alertRows = state.alerts.length
    ? state.alerts
        .map((a) => {
          const target =
            a.channel_type === "email"
              ? a.email_to
              : a.channel_type === "telegram"
              ? a.target_url.replace(/^telegram:/, "")
              : a.target_url;
          const secretBadge = a.has_secret
            ? a.channel_type === "telegram"
              ? ' <span class="badge badge-muted">BOT AEAD</span>'
              : ' <span class="badge badge-muted">HMAC</span>'
            : "";
          const trig =
            a.trigger_type === "threshold"
              ? `${a.trigger_type} (>=${a.threshold_count}/${a.window_sec}s)`
              : a.trigger_type;
          return `
          <tr>
            <th scope="row">${esc(a.name)}</th>
            <td data-label="Trigger">${esc(trig)}</td>
            <td data-label="Channel">${esc(a.channel_type)}${secretBadge}</td>
            <td data-label="Target" class="mono">${esc(target)}</td>
            <td data-label="Actions">
              <div class="row-gap">
                <button type="button" data-test-alert="${a.id}">Test</button>
                <button type="button" class="btn-danger" data-del-alert="${a.id}">Delete</button>
              </div>
            </td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="5">No alert rules yet.</td></tr>`;

  return `
    <div class="page-header">
      <h1 class="page-title">Uptime Heartbeats &amp; Alerts</h1>
      <div class="row-gap">
        <button type="button" id="btn-new-alert">New Alert Rule</button>
        <div class="cta-dock">
          <button type="button" id="btn-new-monitor" data-primary-cta="true">New Heartbeat Monitor</button>
        </div>
      </div>
    </div>

    <div class="stack-col">
      <section class="card">
        <h2>Heartbeat Monitors</h2>
        ${renderDataTable("mon-cap", "Monitors", ["Name", "Status", "Interval", "Check-in Endpoint", "Actions"], monRows)}
      </section>

      <section class="card">
        <h2>Alert Rules (Webhook / Slack / Discord / SMTP)</h2>
        ${renderDataTable("al-cap", "Alerts", ["Name", "Trigger", "Channel", "Target", "Actions"], alertRows)}
      </section>
    </div>`;
}

function renderProjectsTab(): string {
  const origin = publicOrigin();
  const firstProj = state.projects[0];
  const sampleDsn = formatProjectDsn(firstProj);

  const projCards = state.projects
    .map((p) => {
      const dsn = formatProjectDsn(p, "(no active key)");
      return `
        <article class="card stack-col">
          <div class="row-gap">
            <strong>${esc(p.name)}</strong>
            <span class="badge badge-muted">${esc(p.platform)}</span>
            <span class="mono">ID: ${p.id}</span>
          </div>
          <div class="mono">DSN: ${esc(dsn)}</div>
          <div class="row-gap">
            <button type="button" data-connect-app="${p.id}">Connect App</button>
            <button type="button" data-copy-text="${esc(dsn)}">Copy DSN</button>
            <button type="button" data-open-proj-settings="${p.id}">Filters &amp; Scrubbing</button>
            <button type="button" data-open-proj-keys="${p.id}">DSN Keys</button>
            ${
              p.tunnel_slug
                ? `<span class="mono">Tunnel: /t/${esc(p.tunnel_slug)}</span>`
                : `<button type="button" data-enable-tunnel="${esc(p.slug)}">Enable Anti-AdBlock Tunnel</button>`
            }
          </div>
        </article>`;
    })
    .join("");

  const tokRows = state.tokens
    .map(
      (t) => `
      <tr>
        <th scope="row">${esc(t.name)}</th>
        <td data-label="Prefix" class="mono">${esc(t.token_prefix)}...</td>
        <td data-label="Role">${esc(t.role)}</td>
        <td data-label="Scopes" class="mono">${esc(t.scopes || "(default)")}</td>
        <td data-label="Expires" class="tabular">${esc(t.expires_at ? t.expires_at.slice(0, 10) : "Never")}</td>
        <td data-label="Revoke"><button type="button" class="btn-danger" data-del-token="${t.id}">Revoke</button></td>
      </tr>`
    )
    .join("");

  const memberRows = state.members
    .map((m) => {
      const isSelf = state.user?.id === m.user_id;
      return `
      <tr>
        <th scope="row">
          <div>${esc(m.name)}</div>
          <div class="mono">${esc(m.email)}</div>
        </th>
        <td data-label="Role">
          <select id="member-role-${m.user_id}" name="member_role_${m.user_id}" aria-label="Role for ${esc(m.email)}" data-member-role="${m.user_id}" ${isSelf ? "disabled" : ""}>
            <option value="owner" ${m.role === "owner" ? "selected" : ""}>owner</option>
            <option value="manager" ${m.role === "manager" ? "selected" : ""}>manager</option>
            <option value="admin" ${m.role === "admin" ? "selected" : ""}>admin</option>
            <option value="member" ${m.role === "member" ? "selected" : ""}>member</option>
            <option value="viewer" ${m.role === "viewer" ? "selected" : ""}>viewer</option>
          </select>
        </td>
        <td data-label="Status">
          <span class="badge badge-${m.is_active ? "ok" : "muted"}">${m.is_active ? "active" : "inactive"}</span>
        </td>
        <td data-label="Action">
          <button type="button" class="btn-danger" data-del-member="${m.user_id}" ${isSelf ? "disabled" : ""}>Remove</button>
        </td>
      </tr>`;
    })
    .join("");

  const inviteRows = state.invitations
    .map(
      (inv) => `
      <tr>
        <th scope="row" class="mono">${esc(inv.email)}</th>
        <td data-label="Role">${esc(inv.role)}</td>
        <td data-label="Status">
          <span class="badge badge-${inv.accepted_at ? "ok" : "info"}">${inv.accepted_at ? "Accepted" : "Pending"}</span>
        </td>
        <td data-label="Expires" class="tabular">${esc(inv.expires_at.slice(0, 16).replace("T", " "))}</td>
        <td data-label="Action"><button type="button" class="btn-danger" data-del-invite="${inv.id}">Revoke</button></td>
      </tr>`
    )
    .join("");

  return `
    <div class="page-header">
      <h1 class="page-title">Projects, DSNs &amp; SDK Integrations</h1>
      <div class="cta-dock">
        <button type="button" id="btn-new-project" data-primary-cta="true">Create Project</button>
      </div>
    </div>

    <div class="grid-2">${projCards}</div>

    <section class="card stack-col">
      <div class="row-gap">
        <h2>Team Members</h2>
        <button type="button" id="btn-create-invite-link">Generate Invite Link (72h)</button>
        <button type="button" id="btn-add-member">Add Member</button>
      </div>
      ${
        state.lastInviteUrl
          ? `<div class="secret-banner secret-banner-info">Invite link (72h): <span class="mono">${esc(state.lastInviteUrl)}</span> <button type="button" data-copy-text="${esc(state.lastInviteUrl)}">Copy Link</button></div>`
          : ""
      }
      ${renderDataTable("mem-cap", "Team Members", ["Member", "Role", "Status", "Action"], memberRows || '<tr><td colspan="4">No team members found.</td></tr>')}
      <h3>Expiring Pending / Historical Invitations</h3>
      ${renderDataTable("inv-cap", "Organization Invitations", ["Email", "Role", "Status", "Expires", "Action"], inviteRows || '<tr><td colspan="5">No invite links generated yet.</td></tr>')}
    </section>

    <section class="card">
      <h2>Drop-in SDK Quickstart (1-Tag Browser + Zero-Dep CLI + GlitchTip)</h2>
      <p>1. Browser 1-Tag Auto-Init (&lt; 4 KB, CSP + SRI Ready, zero inline JS):</p>
      <pre class="snippet-box">&lt;script src="${esc(origin)}/sdk/bugfinder-mini.js" data-dsn="${esc(sampleDsn)}"${
        state.sdkMeta?.mini_sdk_sri ? ` integrity="${esc(state.sdkMeta.mini_sdk_sri)}"` : ""
      } crossorigin="anonymous" async&gt;&lt;/script&gt;</pre>
      <p>2. Terminal Zero-Dep CLI (Auto-Config + Process Wrapper):</p>
      <pre class="snippet-box">bugfinder init --dsn "${esc(sampleDsn)}"
bugfinder wrap --dsn "${esc(sampleDsn)}" -- node server.js</pre>
      <p>3. Official Sentry SDKs (@sentry/browser / @sentry/node / sentry-sdk) &amp; GlitchTip .env:</p>
      <pre class="snippet-box">GLITCHTIP_ENABLED=true
GLITCHTIP_DSN=${esc(sampleDsn)}
GLITCHTIP_API_URL=${esc(origin)}
GLITCHTIP_ORGANIZATION=${esc(state.orgSlug)}</pre>
      <p>4. OpenTelemetry OTLP/HTTP Logs + Terminal Tail + MCP Agent:</p>
      <pre class="snippet-box">POST ${esc(origin)}/api/${firstProj ? firstProj.id : 1}/otlp/v1/logs  (Authorization: Bearer ${esc(firstProj?.dsn_public_key || "<KEY>")})
bugfinder tail --url ${esc(origin)} --org ${esc(state.orgSlug)} --token &lt;API_TOKEN&gt;
bugfinder mcp --org ${esc(state.orgSlug)} --token &lt;API_TOKEN&gt;</pre>
    </section>

    <section class="card stack-col">
      <div class="row-gap">
        <h2>API Tokens (CLI / MCP / ReadClient)</h2>
        <button type="button" id="btn-create-token">Generate Scoped API Token</button>
      </div>
      ${
        state.lastCreatedToken
          ? `<div class="secret-banner secret-banner-ok">Copy token now (shown once): <span class="mono">${esc(state.lastCreatedToken)}</span> <button type="button" data-copy-text="${esc(state.lastCreatedToken)}">Copy Token</button></div>`
          : ""
      }
      ${renderDataTable("tok-cap", "API Tokens", ["Name", "Prefix", "Role", "Scopes", "Expires", "Action"], tokRows || '<tr><td colspan="6">No API tokens yet.</td></tr>')}
    </section>`;
}

function getEffectiveSelfStatus(): {
  status: "ok" | "warn" | "error";
  badgeClass: string;
  badgeText: string;
  unackErrors: number;
  missingCount: number;
} {
  const serverUnack = state.selfCheck?.unacknowledged_error_count ?? 0;
  const localCount = state.localSelfErrors.length;
  const unackErrors = serverUnack + localCount;
  const missingCount = state.selfCheck?.missing_count ?? 0;

  if (state.selfCheck?.overall_status === "error" || localCount > 0) {
    return {
      status: "error",
      badgeClass: "error",
      badgeText: unackErrors > 0 ? `ERR (${unackErrors})` : "ERR",
      unackErrors,
      missingCount
    };
  }
  if (state.selfCheck?.overall_status === "warn") {
    return {
      status: "warn",
      badgeClass: "warn",
      badgeText: missingCount > 0 ? `WARN (${missingCount})` : "WARN",
      unackErrors,
      missingCount
    };
  }
  return {
    status: "ok",
    badgeClass: "ok",
    badgeText: "OK",
    unackErrors,
    missingCount
  };
}

function renderShieldSubTabsHtml(): string {
  return `
    <div class="subtabs" role="tablist" aria-label="Security Shield Sub-Tabs">
      <button type="button" class="subtab-btn" role="tab" aria-selected="${state.shieldSubTab === "anti-rea" ? "true" : "false"}" data-shield-subtab="anti-rea">Anti-REA Shield</button>
      <button type="button" class="subtab-btn" role="tab" aria-selected="${state.shieldSubTab === "mfa" ? "true" : "false"}" data-shield-subtab="mfa">Account &amp; MFA</button>
      <button type="button" class="subtab-btn" role="tab" aria-selected="${state.shieldSubTab === "audit" ? "true" : "false"}" data-shield-subtab="audit">Audit &amp; Org</button>
    </div>`;
}

function renderShieldMfaSubTab(): string {
  const mfa = state.mfaStatus;
  const totpOn = Boolean(mfa?.totp_enabled || state.user?.totp_enabled);
  const enroll = state.totpEnrollData;
  const recCodes = state.recoveryCodes;

  const qrPreview = enroll && enroll.qr_svg.startsWith('<svg class="qr-svg"') ? enroll.qr_svg : "";
  const passkeyRows = (mfa?.passkeys || []).length
    ? (mfa?.passkeys || [])
        .map(
          (pk) => `
          <tr>
            <th scope="row">${esc(pk.name)}</th>
            <td data-label="Algorithm" class="mono">${pk.cose_alg === -7 ? "ES256" : pk.cose_alg === -8 ? "Ed25519" : esc(pk.cose_alg)}</td>
            <td data-label="Counter" class="tabular">${pk.sign_count}</td>
            <td data-label="Action"><button type="button" class="btn-danger" data-del-passkey="${pk.id}">Remove</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4">No WebAuthn Passkeys registered yet.</td></tr>`;

  const sessionRows = state.sessions.length
    ? state.sessions
        .map(
          (s) => `
          <tr>
            <th scope="row">
              <div>${esc(s.user_agent)}</div>
              <div class="mono">IP HMAC: ${esc(s.ip_hmac_short)}</div>
            </th>
            <td data-label="Last Seen" class="tabular">${esc(s.last_seen_at.slice(0, 19).replace("T", " "))}</td>
            <td data-label="Status">${s.is_current ? '<span class="badge badge-ok">Current</span>' : '<span class="badge badge-muted">Active</span>'}</td>
            <td data-label="Action"><button type="button" class="btn-danger" data-revoke-session="${s.id}" ${s.is_current ? "disabled" : ""}>Revoke</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4">No active sessions found.</td></tr>`;

  return `
    <div class="page-header">
      <h1 class="page-title">Account, 2FA Authentication (TOTP) &amp; Passkeys</h1>
      <div class="cta-dock">
        <button type="button" id="btn-refresh-shield" data-primary-cta="true">Refresh Security</button>
      </div>
    </div>
    ${renderShieldSubTabsHtml()}
    <div class="stack-col">
      <section class="card stack-col">
        <div class="row-gap">
          <h2>Two-Factor Authentication (TOTP RFC 6238)</h2>
          <span class="badge badge-${totpOn ? "ok" : "warn"}">${totpOn ? "Enabled" : "Disabled"}</span>
          ${totpOn ? `<span class="badge badge-info">Recovery codes left: ${mfa?.recovery_codes_remaining ?? 0}</span>` : ""}
        </div>
        ${
          !totpOn
            ? `<div class="row-gap"><button type="button" id="btn-totp-enroll">Configure 2FA (TOTP)</button></div>`
            : `<div class="row-gap">
                <button type="button" id="btn-regen-recovery">Regenerate Recovery Codes</button>
                <button type="button" class="btn-danger" id="btn-totp-disable">Disable 2FA</button>
              </div>`
        }
        ${
          enroll
            ? `<div class="qr-box">
                ${qrPreview}
                <div class="stack-col">
                  <div><strong>Scan in your authenticator app</strong> or copy the Base32 secret key:</div>
                  <div class="mono">${esc(enroll.secret_b32)}</div>
                  <button type="button" data-copy-text="${esc(enroll.secret_b32)}">Copy Base32 Secret</button>
                  <form id="totp-confirm-form" class="row-gap">
                    <label for="totp-confirm-code">6-Digit Code
                      <input id="totp-confirm-code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" required autocomplete="one-time-code" placeholder="123456">
                    </label>
                    <button type="submit">Enable 2FA</button>
                  </form>
                </div>
              </div>`
            : ""
        }
        ${
          recCodes
            ? `<div class="stack-col">
                <div class="badge badge-ok">Save these 10 recovery codes (shown only once):</div>
                <div class="code-grid">${recCodes.map((c) => `<div class="code-pill">${esc(c)}</div>`).join("")}</div>
                <button type="button" data-copy-text="${esc(recCodes.join("\n"))}">Copy Codes</button>
              </div>`
            : ""
        }
      </section>

      <section class="card stack-col">
        <h2>Passkeys (WebAuthn FIDO2)</h2>
        <form id="passkey-reg-form" class="row-gap">
          <label for="passkey-name-input">Device Name
            <input id="passkey-name-input" name="name" type="text" required autocomplete="off" placeholder="MacBook / YubiKey / Chrome">
          </label>
          <button type="submit">Register Passkey</button>
        </form>
        ${renderDataTable("pk-cap", "Registered Passkeys", ["Name", "Algorithm", "Sign Count", "Action"], passkeyRows)}
      </section>

      <section class="card stack-col">
        <h2>Change Password</h2>
        <form id="pw-change-form" class="stack-col">
          <input class="hp-field" type="text" tabindex="-1" aria-hidden="true" autocomplete="username" value="${esc(state.user?.email || "")}" readonly>
          <label for="pw-cur">Current Password
            <input id="pw-cur" name="current_password" type="password" required autocomplete="current-password">
          </label>
          <label for="pw-new">New Password (min 10 chars; revokes other sessions)
            <input id="pw-new" name="new_password" type="password" required minlength="10" autocomplete="new-password">
          </label>
          <div><button type="submit">Update Password</button></div>
        </form>
      </section>

      <section class="card stack-col">
        <div class="row-gap">
          <h2>Active Sessions</h2>
          <button type="button" class="btn-danger" id="btn-revoke-other-sessions">Revoke Other Sessions</button>
        </div>
        ${renderDataTable("sess-cap", "Active Sessions", ["User Agent / IP HMAC", "Last Seen", "Status", "Action"], sessionRows)}
      </section>
    </div>`;
}

function renderShieldAuditSubTab(): string {
  const s = state.orgSecurity;
  const ver = state.auditVerify;
  const rows = state.auditLogs.length
    ? state.auditLogs
        .map(
          (a) => `
          <tr>
            <th scope="row" class="tabular">${esc(a.created_at.slice(0, 19).replace("T", " "))}</th>
            <td data-label="Actor">${esc(a.actor_email)}</td>
            <td data-label="Action"><span class="badge badge-muted">${esc(a.action)}</span></td>
            <td data-label="Target" class="mono">${esc(a.target_type)}:${esc(a.target_id)}</td>
            <td data-label="SHA-256 Hash" class="mono">${esc(a.entry_hash.slice(0, 14))}...</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No entries in audit chain yet.</td></tr>`;

  return `
    <div class="page-header">
      <h1 class="page-title">Immutable Audit Log &amp; Organization Policies</h1>
      <div class="cta-dock">
        <button type="button" id="btn-refresh-shield" data-primary-cta="true">Refresh Audit</button>
      </div>
    </div>
    ${renderShieldSubTabsHtml()}
    <div class="stack-col">
      <section class="card stack-col">
        <h2>Organization Security Policies</h2>
        <form id="org-sec-form" class="stack-col">
          <label class="check-row" for="org-sec-ip">
            <input id="org-sec-ip" type="checkbox" name="scrub_ip_addresses" ${s.scrub_ip_addresses ? "checked" : ""}>
            <span>Scrub IP addresses globally (overrides all org projects)</span>
          </label>
          <label class="check-row" for="org-sec-mfa">
            <input id="org-sec-mfa" type="checkbox" name="require_mfa_for_admins" ${s.require_mfa_for_admins ? "checked" : ""}>
            <span>Require MFA (TOTP or Passkey) for Owners/Admins</span>
          </label>
          <label for="org-sec-throttle">Global Event Throttle (0% to 100% dropped)
            <input id="org-sec-throttle" name="event_throttle_rate" type="number" min="0" max="100" value="${s.event_throttle_rate ?? 0}">
          </label>
          <div><button type="submit">Save Organization Policies</button></div>
        </form>
      </section>

      <section class="card stack-col">
        <div class="row-gap">
          <h2>SHA-256 Hash-Chained Audit Trail</h2>
          <button type="button" id="btn-verify-audit">Verify Integrity</button>
          ${
            ver
              ? `<span class="badge badge-${ver.valid ? "ok" : "error"}">${ver.valid ? "Valid" : "Tampered"} (${ver.checked_entries} entries)</span>`
              : ""
          }
        </div>
        ${ver && !ver.valid ? `<div class="badge badge-error">${esc(ver.detail)}</div>` : ""}
        ${renderDataTable("aud-cap", "Audit Log Chain", ["Timestamp", "Actor", "Action", "Target", "SHA-256 Hash"], rows)}
      </section>
    </div>`;
}

function renderShieldTab(): string {
  if (state.shieldSubTab === "mfa") return renderShieldMfaSubTab();
  if (state.shieldSubTab === "audit") return renderShieldAuditSubTab();
  const origin = publicOrigin();
  const firstProj = state.projects[0];
  const sampleDsn = formatProjectDsn(firstProj);
  const pid = firstProj ? firstProj.id : 1;
  const pslug = firstProj?.slug || "app";
  const org = state.orgSlug;
  const shCfg = firstProj?.filters?.shield;
  const mode = shCfg?.mode || "detect";
  const threshold = shCfg?.quarantine_threshold ?? 80;
  const canaries = shCfg?.canary_globals ?? ["__BF_INTERNAL_SECRETS__"];
  const s = state.shieldSummary;

  const projOpts = state.projects
    .map(
      (p) =>
        `<option value="${p.id}" ${state.shieldProjectFilter === p.id ? "selected" : ""}>${esc(p.name)}</option>`
    )
    .join("");

  const qRows = state.shieldQuarantine.length
    ? state.shieldQuarantine
        .map(
          (q) => `
          <tr>
            <th scope="row"><span class="badge badge-${q.subject_type === "ip" ? "error" : "warn"}">${esc(q.subject_type)}</span></th>
            <td data-label="Subject HMAC" class="mono">${esc(q.subject_hmac.slice(0, 16))}...</td>
            <td data-label="Reason">${esc(q.reason)}</td>
            <td data-label="Score" class="tabular">${q.risk_score}</td>
            <td data-label="Expires" class="tabular">${esc(q.expires_at.slice(0, 19).replace("T", " "))}</td>
            <td data-label="Action"><button type="button" class="btn-danger" data-del-quarantine="${q.id}">Release</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6">No active browser sessions or IPs in quarantine.</td></tr>`;

  const evRows = state.shieldEvents.length
    ? state.shieldEvents
        .map(
          (e) => `
          <tr>
            <th scope="row" class="mono">${esc(e.signal_type)}</th>
            <td data-label="Category"><span class="badge badge-muted">${esc(e.category)}</span></td>
            <td data-label="Severity / Score">
              <span class="badge badge-${e.severity === "critical" || e.severity === "high" ? "error" : e.severity === "medium" ? "warn" : "info"}">${esc(e.severity)} (${e.risk_score})</span>
            </td>
            <td data-label="Source / Path" class="mono">${esc(e.source_kind)} &middot; ${esc(e.path || "-")}</td>
            <td data-label="Action / Time" class="tabular">${esc(e.action_taken)} &middot; ${esc(e.timestamp.slice(11, 19))}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">No Anti-REA, Log-IDS, or secret leak events detected yet.</td></tr>`;

  const snipBrowser = `<script src="${origin}/sdk/bugfinder-shield.js"></script>
<script>
  BugFinderShield.init({
    dsn: "${sampleDsn}",
    mode: "${mode}",
    threshold: ${threshold},
    canaryGlobals: ${JSON.stringify(canaries)},
    clearStorageKeys: ["auth_token"]
  });
</script>`;

  const snipNode = `// Express Anti-REA & Blocklist Middleware
const crypto = require("node:crypto");
const cache = { etag: "", ipKey: "", ips: new Set(), sids: new Set(), exp: 0 };
async function syncBlocklist() {
  if (Date.now() < cache.exp) return;
  const r = await fetch("${origin}/api/0/projects/${org}/${pslug}/shield/blocklist/", {
    headers: { Authorization: "Bearer <API_TOKEN>", "If-None-Match": cache.etag }
  });
  cache.exp = Date.now() + 10000;
  if (r.status === 200) {
    cache.etag = r.headers.get("etag") || "";
    const { ip_hmac_key, entries } = await r.json();
    cache.ipKey = ip_hmac_key || "";
    cache.ips = new Set(entries.filter((e) => e.subject_type === "ip").map((e) => e.subject_hmac));
    cache.sids = new Set(entries.filter((e) => e.subject_type === "session").map((e) => e.subject_hmac));
  }
}
app.use(async (req, res, next) => {
  await syncBlocklist().catch(() => {});
  if (cache.ipKey && cache.ips.has(crypto.createHmac("sha256", cache.ipKey).update(req.ip || "").digest("hex"))) {
    return res.status(403).end();
  }
  if (req.path.endsWith(".js.map") || req.path === "/.env" || req.path === "/.git/config") {
    void fetch("${origin}/api/${pid}/shield/", {
      method: "POST",
      headers: { Authorization: "Bearer <API_TOKEN>", "Content-Type": "application/json" },
      body: JSON.stringify({ signals: [req.path.endsWith(".map") ? "sourcemap_harvest" : "canary_route_hit"], actor_ip: req.ip, path: req.path })
    }).catch(() => {});
    return res.status(404).end();
  }
  next();
});`;

  const snipPhp = `// Laravel / PHP Shield + SourceMap & Canary Guard
if (str_ends_with($request->path(), '.js.map') || in_array('/' . ltrim($request->path(), '/'), ['/.env', '/.git/config'], true)) {
    Http::withToken(config('services.bugfinder.api_token'))->timeout(1)->post(
        '${origin}/api/${pid}/shield/',
        ['signals' => [str_ends_with($request->path(), '.js.map') ? 'sourcemap_harvest' : 'canary_route_hit'], 'actor_ip' => $request->ip(), 'path' => '/' . $request->path()]
    );
    abort(404);
}`;

  const snipPython = `# FastAPI Anti-REA + Debugger Check + Blocklist Sync
import sys, httpx
if sys.gettrace() is not None:
    httpx.post("${origin}/api/${pid}/shield/", headers={"Authorization": "Bearer <API_TOKEN>"}, json={"signals": ["runtime_debugger_attached"], "path": "/startup"}, timeout=1.5)`;

  return `
    <div class="page-header">
      <h1 class="page-title">Anti-REA Shield &amp; Mini-IDS</h1>
      <div class="row-gap">
        <button type="button" id="btn-shield-settings">Configure Project Shield</button>
        <div class="cta-dock">
          <button type="button" id="btn-refresh-shield" data-primary-cta="true">Refresh Shield</button>
        </div>
      </div>
    </div>
    ${renderShieldSubTabsHtml()}

    <div class="toolbar">
      <label for="shield-project-filter">Project
        <select id="shield-project-filter" name="shield_project_id">
          <option value="" ${state.shieldProjectFilter === null ? "selected" : ""}>All Projects</option>
          ${projOpts}
        </select>
      </label>
    </div>

    <div class="kpi-grid">
      <div class="card"><div class="kpi-label">Threats (24h)</div><div class="kpi-value tabular">${s.events_24h}</div></div>
      <div class="card"><div class="kpi-label">High / Critical</div><div class="kpi-value tabular">${s.high_critical_24h}</div></div>
      <div class="card"><div class="kpi-label">Secret Leaks Caught</div><div class="kpi-value tabular">${s.secret_leaks_24h}</div></div>
      <div class="card"><div class="kpi-label">Active Quarantines</div><div class="kpi-value tabular">${s.active_quarantines}</div></div>
    </div>

    <div class="stack-col">
      <section class="card stack-col">
        <h2>Active Quarantine (CGNAT-Safe: Browser Sessions / Verified Backend IPs)</h2>
        ${renderDataTable("sh-q-cap", "Active quarantine entries", ["Type", "HMAC", "Reason", "Score", "Expires", "Action"], qRows)}
      </section>

      <section class="card stack-col">
        <h2>Anti-REA, Log-IDS &amp; Secret Leak Radar Events</h2>
        ${renderDataTable("sh-ev-cap", "Security events", ["Signal", "Category", "Severity / Score", "Source & Path", "Action / Time"], evRows)}
      </section>

      <section class="card stack-col">
        <h2>1-Click Drop-In App Protections</h2>
        <div>
          <p><strong>1. Browser Anti-REA Shield (~3 KB gzip, zero-dep, CDP/Hook/Canary Guard):</strong></p>
          <pre class="snippet-box">${esc(snipBrowser)}</pre>
          <button type="button" data-copy-text="${esc(snipBrowser)}">Copy Browser Snippet</button>
        </div>
        <div>
          <p><strong>2. Node / Express Middleware (Blocklist ETag + SourceMap &amp; Canary Trap):</strong></p>
          <pre class="snippet-box">${esc(snipNode)}</pre>
          <button type="button" data-copy-text="${esc(snipNode)}">Copy Node Middleware</button>
        </div>
        <div>
          <p><strong>3. Laravel / PHP Middleware:</strong></p>
          <pre class="snippet-box">${esc(snipPhp)}</pre>
          <button type="button" data-copy-text="${esc(snipPhp)}">Copy PHP Middleware</button>
        </div>
        <div>
          <p><strong>4. Python / FastAPI Debugger &amp; Anti-REA Guard:</strong></p>
          <pre class="snippet-box">${esc(snipPython)}</pre>
          <button type="button" data-copy-text="${esc(snipPython)}">Copy Python Snippet</button>
        </div>
      </section>
    </div>`;
}

function renderSelfCheckBanner(): string {
  if (state.tab === "selfcheck") return "";
  const summary = getEffectiveSelfStatus();
  if (summary.status === "ok" && summary.missingCount === 0 && summary.unackErrors === 0) {
    return "";
  }
  const stripClass =
    summary.status === "error" ? "selfcheck-strip-error" : "selfcheck-strip-warn";
  const label =
    summary.status === "error"
      ? `Auto-Check detected ${summary.unackErrors} internal error(s) or critical failure`
      : `Auto-Check: ${summary.missingCount} recommended setup item(s) pending`;

  return `
    <div class="selfcheck-strip ${stripClass}" role="status">
      <div class="selfcheck-strip-copy">
        <span class="badge badge-${esc(summary.badgeClass)}">${esc(summary.badgeText)}</span>
        <strong>${esc(label)}</strong>
      </div>
      <button type="button" id="btn-open-selfcheck" data-tab="selfcheck">Open Auto-Check</button>
    </div>`;
}

function renderSelfCheckTab(): string {
  const rep = state.selfCheck;
  const summary = getEffectiveSelfStatus();
  const origin = publicOrigin();
  const sampleDsn = formatProjectDsn(state.projects[0]);

  const rssMb = rep?.vm_rss_bytes != null ? (rep.vm_rss_bytes / (1024 * 1024)).toFixed(1) : "-";
  const dbMb = rep ? (rep.db_size_bytes / (1024 * 1024)).toFixed(2) : "-";

  const mergedErrors: Array<{
    source: string;
    component: string;
    severity: string;
    message: string;
    detail: string | null;
    count: number;
    time: string;
  }> = [
    ...state.localSelfErrors.map((e) => ({
      source: e.source,
      component: e.component,
      severity: e.severity,
      message: e.message,
      detail: e.detail || null,
      count: 1,
      time: e.timestamp.slice(11, 19)
    })),
    ...(rep?.self_errors || []).map((e) => ({
      source: e.source,
      component: e.component,
      severity: e.severity,
      message: e.message,
      detail: e.detail,
      count: e.count,
      time: new Date(e.timestamp_ms).toISOString().slice(11, 19)
    }))
  ];

  const errRows = mergedErrors.length
    ? mergedErrors
        .map(
          (e) => `
          <tr>
            <th scope="row" class="mono">${esc(e.source)}</th>
            <td data-label="Component" class="mono">${esc(e.component)}</td>
            <td data-label="Severity"><span class="badge badge-${esc(e.severity === "warn" ? "warn" : "error")}">${esc(e.severity)}</span></td>
            <td data-label="Message">
              <div>${esc(e.message)}</div>
              ${e.detail ? `<div class="mono">${esc(e.detail)}</div>` : ""}
            </td>
            <td data-label="Count / Time" class="tabular">${e.count}x &middot; ${esc(e.time)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">Zero internal app errors captured in this session or runtime buffer.</td></tr>`;

  const checkRows = rep?.checks.length
    ? rep.checks
        .map(
          (c) => `
          <tr>
            <th scope="row">${esc(c.title)}</th>
            <td data-label="Category"><span class="badge badge-muted">${esc(c.category)}</span></td>
            <td data-label="Status"><span class="badge badge-${esc(c.status)}">${esc(c.status)}</span></td>
            <td data-label="Detail">${esc(c.detail)}</td>
            <td data-label="Fix">${c.fix ? esc(c.fix) : '<span class="badge badge-ok">Ready</span>'}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5">Loading diagnostics...</td></tr>`;

  const probeHtml = state.lastProbe
    ? `
      <section class="card stack-col">
        <div class="row-gap">
          <h2>E2E Self-Test Result</h2>
          <span class="badge badge-${state.lastProbe.ok ? "ok" : "error"}">${state.lastProbe.ok ? "ALL PASSED" : "FAILED"}</span>
        </div>
        <div class="probe-list">
          ${state.lastProbe.steps
            .map(
              (s) => `
              <div class="probe-item">
                <div>
                  <strong class="mono">${esc(s.name)}</strong>
                  <div>${esc(s.detail)}</div>
                </div>
                <span class="badge badge-${s.ok ? "ok" : "error"}">${s.ok ? "OK" : "FAIL"}</span>
              </div>`
            )
            .join("")}
        </div>
      </section>`
    : "";

  const totalErrCount = mergedErrors.length;
  const cmdServiceInstall = `./scripts/install.sh --service && bugfinder doctor`;
  const cmdDockerInstall = `./scripts/install.sh --docker`;
  const cmdMiniSdk = `<script src="${origin}/sdk/bugfinder-mini.js"></script>\n<script>\n  BugFinder.init({ dsn: "${sampleDsn}", environment: "production" });\n  BugFinder.logger.info("App started");\n</script>`;
  const cmdSentryEnv = `SENTRY_DSN=${sampleDsn}\nGLITCHTIP_ENABLED=true\nGLITCHTIP_DSN=${sampleDsn}\nGLITCHTIP_API_URL=${origin}\nGLITCHTIP_ORGANIZATION=${state.orgSlug}`;

  return `
    <div class="page-header">
      <h1 class="page-title">Auto-Check &amp; Self-Diagnostics</h1>
      <div class="row-gap">
        <button type="button" id="btn-refresh-selfcheck">Refresh Diagnostics</button>
        ${
          totalErrCount > 0 || (rep?.unacknowledged_error_count ?? 0) > 0
            ? `<button type="button" id="btn-ack-selfcheck" class="btn-danger">Acknowledge / Clear Errors</button>`
            : ""
        }
        <div class="cta-dock">
          <button type="button" id="btn-run-self-probe" data-primary-cta="true" ${state.probeRunning ? "disabled" : ""}>
            ${state.probeRunning ? "Running E2E Self-Test..." : "Run E2E Self-Test"}
          </button>
        </div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Overall Status</div>
        <div class="kpi-value"><span class="badge badge-${esc(summary.badgeClass)}">${esc(summary.badgeText)}</span></div>
      </div>
      <div class="card">
        <div class="kpi-label">Internal Errors</div>
        <div class="kpi-value tabular">${summary.unackErrors}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Pending Items</div>
        <div class="kpi-value tabular">${summary.missingCount}</div>
      </div>
      <div class="card">
        <div class="kpi-label">RAM / Disk (${esc(rep?.engine || "sqlite")})</div>
        <div class="kpi-value tabular">${esc(rssMb)} MB / ${esc(dbMb)} MiB</div>
      </div>
    </div>

    <div class="stack-col">
      ${probeHtml}

      <section class="card stack-col">
        <h2>Internal Application Errors</h2>
        ${renderDataTable("self-err-cap", "Internal application errors", ["Source", "Component", "Severity", "Message & Detail", "Count / Time"], errRows)}
      </section>

      <section class="card stack-col">
        <h2>Auto-Check Diagnostics (System &amp; Setup Readiness)</h2>
        ${renderDataTable("self-chk-cap", "System readiness diagnostics", ["Check", "Category", "Status", "Detail", "Remediation"], checkRows)}
      </section>

      <section class="card stack-col">
        <h2>One-Command Install (Server + Project SDK)</h2>
        <div>
          <p><strong>1. Install binary + systemd --user service + auto-check:</strong></p>
          <pre class="snippet-box">${esc(cmdServiceInstall)}</pre>
          <button type="button" data-copy-text="${esc(cmdServiceInstall)}">Copy Service Install</button>
        </div>
        <div>
          <p><strong>2. Run in hardened Docker container (128 MB RAM limit):</strong></p>
          <pre class="snippet-box">${esc(cmdDockerInstall)}</pre>
          <button type="button" data-copy-text="${esc(cmdDockerInstall)}">Copy Docker Command</button>
        </div>
        <div>
          <p><strong>3. Browser Mini-SDK (&lt;3 KB zero-dep, errors + structured logs):</strong></p>
          <pre class="snippet-box">${esc(cmdMiniSdk)}</pre>
          <button type="button" data-copy-text="${esc(cmdMiniSdk)}">Copy Browser Snippet</button>
        </div>
        <div>
          <p><strong>4. .env for Official Sentry SDKs / GlitchTip Drop-In:</strong></p>
          <pre class="snippet-box">${esc(cmdSentryEnv)}</pre>
          <button type="button" data-copy-text="${esc(cmdSentryEnv)}">Copy .env Variables</button>
        </div>
      </section>
    </div>`;
}

function mountDashboardShell(shellRoot: HTMLElement, dialogsRoot: HTMLElement): void {
  shellRoot.innerHTML = `
    <div id="app-chrome" class="shell">
      <aside class="sidebar">
        <div class="brand-row">
          <div class="brand-title"><span class="brand-mark">BF</span> Bug-Finder</div>
        </div>
        <label for="org-select">Organization
          <select id="org-select" name="org_slug"></select>
        </label>
        <nav class="nav-list" aria-label="Main navigation">
          <button type="button" class="nav-link" data-tab="issues">Issues</button>
          <button type="button" class="nav-link" data-tab="logs">Logs &amp; Tail</button>
          <button type="button" class="nav-link" data-tab="perf">Performance</button>
          <button type="button" class="nav-link" data-tab="routes">Routes</button>
          <button type="button" class="nav-link" data-tab="uptime">Uptime &amp; Alerts</button>
          <button type="button" class="nav-link" data-tab="projects">Projects &amp; SDK</button>
          <button type="button" class="nav-link" data-tab="shield">Security Shield</button>
          <button type="button" class="nav-link" data-tab="selfcheck">
            <span>Auto-Check</span>
            <span class="badge badge-ok" data-selfcheck-badge="1">OK</span>
          </button>
        </nav>
        <div class="sidebar-foot">
          <label for="theme-select">Theme
            <select id="theme-select" name="theme">
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
          <button type="button" id="btn-cmdk">Command Palette (Ctrl+K)</button>
          <button type="button" id="btn-logout">Sign Out</button>
        </div>
      </aside>

      <div>
        <header class="mobile-top-bar">
          <div class="brand-title"><span class="brand-mark">BF</span> Bug-Finder</div>
          <div class="row-gap mobile-top-controls">
            <select id="mobile-org-select" name="mobile_org_slug" class="mobile-org-select" aria-label="Organization"></select>
            <button type="button" data-tab="shield" aria-label="Open Security Shield">Shield</button>
            <button type="button" data-tab="selfcheck" aria-label="Open Auto-Check">
              <span>Auto-Check</span>
              <span class="badge badge-ok" data-selfcheck-badge="1">OK</span>
            </button>
            <button type="button" id="mobile-btn-logout" class="btn-ghost" aria-label="Sign Out">Sign Out</button>
          </div>
        </header>
        <div id="selfcheck-banner-slot"></div>
        <main id="main-pane" class="main-pane"></main>
      </div>

      <nav class="mobile-tabbar" aria-label="Mobile navigation">
        <button type="button" class="nav-link" data-tab="issues">Issues</button>
        <button type="button" class="nav-link" data-tab="logs">Logs</button>
        <button type="button" class="nav-link" data-tab="perf">Perf</button>
        <button type="button" class="nav-link" data-tab="uptime">Uptime</button>
        <button type="button" class="nav-link" data-tab="projects">SDK</button>
      </nav>
    </div>`;

  dialogsRoot.innerHTML = `
    <dialog id="dlg-issue" class="bf-dialog" closedby="any" aria-labelledby="dlg-issue-title">
      <div class="dialog-head">
        <h2 id="dlg-issue-title">Issue</h2>
        <button type="button" id="dlg-issue-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-issue-body"></div>
    </dialog>

    <dialog id="dlg-trace" class="bf-dialog" closedby="any" aria-labelledby="dlg-trace-title">
      <div class="dialog-head">
        <h2 id="dlg-trace-title">Trace Correlation</h2>
        <button type="button" id="dlg-trace-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-trace-body"></div>
    </dialog>

    <dialog id="dlg-filters" class="bf-dialog" closedby="any" aria-labelledby="dlg-filters-title">
      <div class="dialog-head">
        <h2 id="dlg-filters-title">Issue Filters</h2>
        <button type="button" id="dlg-filters-close" data-close-dialog="1">Close</button>
      </div>
      <div class="stack-col">
        <label for="filter-status-sel">Status
          <select id="filter-status-sel" name="filter_status">
            <option value="unresolved">Unresolved</option>
            <option value="resolved">Resolved</option>
            <option value="ignored">Ignored</option>
            <option value="">All</option>
          </select>
        </label>
        <button type="button" id="btn-apply-filters">Apply Filters</button>
      </div>
    </dialog>

    <dialog id="dlg-create" class="bf-dialog" closedby="any" aria-labelledby="dlg-create-title">
      <div class="dialog-head">
        <h2 id="dlg-create-title">Create Resource</h2>
        <button type="button" id="dlg-create-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-create-body"></div>
    </dialog>

    <dialog id="dlg-proj-settings" class="bf-dialog" closedby="any" aria-labelledby="dlg-proj-settings-title">
      <div class="dialog-head">
        <h2 id="dlg-proj-settings-title">Project Filters &amp; Scrubbing</h2>
        <button type="button" id="dlg-proj-settings-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-proj-settings-body"></div>
    </dialog>

    <dialog id="dlg-proj-keys" class="bf-dialog" closedby="any" aria-labelledby="dlg-proj-keys-title">
      <div class="dialog-head">
        <h2 id="dlg-proj-keys-title">Project DSN Keys</h2>
        <button type="button" id="dlg-proj-keys-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-proj-keys-body"></div>
    </dialog>

    <dialog id="dlg-cmdk" class="bf-dialog" closedby="any" aria-labelledby="dlg-cmdk-title">
      <div class="dialog-head">
        <h2 id="dlg-cmdk-title">Quick Jump</h2>
        <button type="button" id="dlg-cmdk-close" data-close-dialog="1">Close</button>
      </div>
      <div class="stack-col">
        <button type="button" data-cmdk-tab="issues">Go to Issues Inbox</button>
        <button type="button" data-cmdk-tab="logs">Go to Structured Logs &amp; Live Tail</button>
        <button type="button" data-cmdk-tab="perf">Go to Performance &amp; Release Health</button>
        <button type="button" data-cmdk-tab="routes">Go to Route Inventory &amp; Metrics</button>
        <button type="button" data-cmdk-tab="uptime">Go to Uptime Monitors &amp; Alerts</button>
        <button type="button" data-cmdk-tab="projects">Go to Projects, DSN &amp; SDK Snippets</button>
        <button type="button" data-cmdk-tab="shield">Go to Anti-REA Security Shield &amp; Mini-IDS</button>
        <button type="button" data-cmdk-tab="selfcheck">Go to Auto-Check &amp; One-Command Install</button>
      </div>
    </dialog>

    <dialog id="dlg-reauth" class="bf-dialog" closedby="any" aria-labelledby="dlg-reauth-title">
      <div class="dialog-head">
        <h2 id="dlg-reauth-title">Step-Up Identity Confirmation</h2>
        <button type="button" id="dlg-reauth-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-reauth-body"></div>
    </dialog>

    <dialog id="dlg-connect-app" class="bf-dialog bf-dialog-wide" closedby="any" aria-labelledby="dlg-connect-title">
      <div class="dialog-head">
        <h2 id="dlg-connect-title">1-Click Connect App</h2>
        <button type="button" id="dlg-connect-close" data-close-dialog="1">Close</button>
      </div>
      <div id="dlg-connect-body"></div>
    </dialog>`;

  bindChromeHandlers();
}

function syncSidebarChrome(): void {
  document.querySelectorAll<HTMLButtonElement>("#app-chrome [data-tab]").forEach((btn) => {
    if (btn.dataset.tab === state.tab) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });

  const orgList = state.orgs.length
    ? state.orgs
    : state.orgSlug
    ? [{ id: 0, slug: state.orgSlug, name: state.orgSlug, role: state.user?.role || "" }]
    : [];
  const sig = orgList.map((o) => `${o.slug}:${o.name}`).join("|");
  for (const selId of ["org-select", "mobile-org-select"]) {
    const sel = document.getElementById(selId) as HTMLSelectElement | null;
    if (!sel) continue;
    if (sel.dataset.sig !== sig) {
      sel.dataset.sig = sig;
      sel.innerHTML = orgList
        .map((o) => `<option value="${esc(o.slug)}">${esc(o.name)} (${esc(o.slug)})</option>`)
        .join("");
    }
    if (sel.value !== state.orgSlug) {
      sel.value = state.orgSlug;
    }
  }

  const themeSel = document.getElementById("theme-select") as HTMLSelectElement | null;
  if (themeSel && themeSel.value !== state.themePref) {
    themeSel.value = state.themePref;
  }

  const logoutBtn = document.getElementById("btn-logout");
  if (logoutBtn && state.user) {
    logoutBtn.textContent = `Sign Out (${state.user.name})`;
  }

  syncSelfCheckSlots(false);
}

function renderMainPane(): void {
  const mainPane = document.getElementById("main-pane");
  if (!mainPane) return;
  let bodyHtml = "";
  if (state.tab === "issues") bodyHtml = renderIssuesTab();
  else if (state.tab === "logs") bodyHtml = renderLogsTab();
  else if (state.tab === "perf") bodyHtml = renderPerfTab();
  else if (state.tab === "routes") bodyHtml = renderRoutesTab();
  else if (state.tab === "uptime") bodyHtml = renderUptimeTab();
  else if (state.tab === "shield") bodyHtml = renderShieldTab();
  else if (state.tab === "selfcheck") bodyHtml = renderSelfCheckTab();
  else bodyHtml = renderProjectsTab();

  mainPane.innerHTML = bodyHtml;
}

function render(): void {
  const roots = ensureRoots();
  if (!roots) return;
  if (state.loading) {
    if (mountedMode !== "loading") {
      mountedMode = "loading";
      roots.dialogs.innerHTML = "";
      roots.shell.innerHTML = `<main class="auth-wrap"><div class="card">Loading Bug-Finder...</div></main>`;
    }
    return;
  }

  if (!state.user || state.inviteToken) {
    closeAllDialogs();
    const targetMode: MountedMode = state.inviteToken
      ? "invite"
      : state.needsSetup
      ? "setup"
      : state.mfaChallenge
      ? "mfa"
      : "login";
    if (mountedMode !== targetMode || targetMode === "mfa" || targetMode === "invite") {
      mountedMode = targetMode;
      roots.dialogs.innerHTML = "";
      roots.shell.innerHTML = renderAuthScreen();
      bindAuthHandlers();
    } else {
      syncSelfCheckSlots();
    }
    return;
  }

  if (mountedMode !== "dashboard") {
    mountedMode = "dashboard";
    mountDashboardShell(roots.shell, roots.dialogs);
  }

  syncSidebarChrome();
  renderMainPane();
}

function isExternalFrame(fr: any): boolean {
  if (fr && fr.in_app === false) return true;
  const path = String(fr?.filename || fr?.abs_path || "").toLowerCase();
  if (!path) return true;
  return (
    path.includes("node_modules") ||
    path.includes("bugfinder-mini.js") ||
    path.includes("bugfinder-shield.js") ||
    path.includes("/_obs/m.js") ||
    path.includes("/_obs/s.js") ||
    path.startsWith("pptr:") ||
    path.includes("puppeteer") ||
    path.includes("playwright") ||
    path.includes("chrome-extension://") ||
    path.includes("moz-extension://") ||
    path.includes("translate.googleapis.com") ||
    path.includes("googletagmanager.com")
  );
}

function renderFrameCard(fr: any, isApp: boolean): string {
  const pre = Array.isArray(fr.pre_context) ? fr.pre_context.join("\n") : "";
  const ctx = fr.context_line ? `<span class="code-line-active">${esc(fr.context_line)}</span>` : "";
  const post = Array.isArray(fr.post_context) ? fr.post_context.join("\n") : "";
  return `
    <div class="stack-frame ${isApp ? "stack-frame-app" : ""}">
      <div class="stack-frame-head">
        <span>${esc(fr.filename || fr.abs_path || "?")} : ${esc(fr.lineno ?? "?")} (${esc(fr.function || "anon")})</span>
        <span>${fr.source_mapped ? '<span class="badge badge-ok">source-mapped</span>' : ""}${isApp ? '<span class="badge badge-info">in_app</span>' : '<span class="badge badge-muted">external</span>'}</span>
      </div>
      ${ctx ? `<pre class="code-ctx">${esc(pre)}\n${ctx}${esc(post)}</pre>` : ""}
    </div>`;
}

function renderKvTable(obj: Record<string, unknown> | undefined | null, emptyText: string): string {
  if (!obj || typeof obj !== "object") return `<p class="muted">${esc(emptyText)}</p>`;
  const entries = Object.entries(obj);
  if (!entries.length) return `<p class="muted">${esc(emptyText)}</p>`;
  return `
    <table class="kv-table">
      <tbody>
        ${entries
          .slice(0, 30)
          .map(([k, v]) => {
            const valStr = typeof v === "string" ? v : JSON.stringify(v);
            return `<tr><th>${esc(k)}</th><td class="mono">${esc(valStr)}</td></tr>`;
          })
          .join("")}
      </tbody>
    </table>`;
}

function populateIssueDialog(): void {
  const titleEl = document.getElementById("dlg-issue-title");
  const bodyEl = document.getElementById("dlg-issue-body");
  if (!titleEl || !bodyEl) return;

  const issue = state.selectedIssue;
  const ev = state.selectedIssueEvent;
  titleEl.textContent = issue ? `${issue.shortId} - ${issue.title}` : "Issue";
  if (!issue) {
    bodyEl.innerHTML = "";
    return;
  }

  const diag = ev?.diagnosis;
  const reqUrl = String(ev?.payload?.request?.url || "");
  const platform = String(ev?.payload?.platform || "unknown");
  const rel = ev?.release || issue.last_release || "";
  const envName = ev?.environment || issue.environment || "production";

  const diagHtml = diag
    ? `
      <div class="diag-card ${diag.is_noise_candidate ? "diag-card-noise" : ""}">
        <div class="row-gap">
          <strong>Diagnosis &amp; Where to Fix</strong>
          <span class="badge badge-info">${esc(diag.category)}</span>
          <span class="badge badge-${diag.severity_hint === "high" ? "error" : diag.severity_hint === "low" ? "muted" : "warn"}">${esc(diag.severity_hint)}</span>
        </div>
        <p>${esc(diag.summary)}</p>
        <p><strong>Where to look:</strong> <span class="mono">${esc(diag.root_cause_file || issue.culprit || "unmapped")}</span></p>
        <p><strong>Suggested fix:</strong> ${esc(diag.suggested_fix)}</p>
        <pre class="snippet-box mono">${esc(diag.search_command)}</pre>
        <div class="row-gap">
          <button type="button" class="issue-action-btn" id="btn-copy-ai-prompt">Copy AI Fix Prompt</button>
          <button type="button" class="issue-action-btn" id="btn-copy-search-cmd">Copy Search Command</button>
        </div>
      </div>`
    : "";

  const appFrameCards: string[] = [];
  const extFrameCards: string[] = [];
  const excVals = ev?.payload?.exception?.values;
  if (Array.isArray(excVals)) {
    for (const exc of excVals) {
      const frames = Array.isArray(exc?.stacktrace?.frames) ? exc.stacktrace.frames.slice().reverse() : [];
      for (const fr of frames) {
        if (isExternalFrame(fr)) {
          extFrameCards.push(renderFrameCard(fr, false));
        } else {
          appFrameCards.push(renderFrameCard(fr, true));
        }
      }
    }
  }

  let framesHtml = "";
  if (appFrameCards.length > 0 && extFrameCards.length > 0) {
    framesHtml = `${appFrameCards.join("")}
      <details class="external-frames">
        <summary>External / SDK frames (${extFrameCards.length})</summary>
        ${extFrameCards.join("")}
      </details>`;
  } else if (appFrameCards.length > 0) {
    framesHtml = appFrameCards.join("");
  } else if (extFrameCards.length > 0) {
    framesHtml = extFrameCards.join("");
  }

  const crumbs = Array.isArray(ev?.payload?.breadcrumbs?.values) ? ev.payload.breadcrumbs.values : [];
  const crumbsHtml = crumbs.length
    ? crumbs
        .slice(-15)
        .map((b: any) => {
          const status = b?.data?.status_code;
          const dur = b?.data?.duration_ms;
          const statusBadge = typeof status === "number" ? ` <span class="badge ${status >= 500 ? "badge-error" : "badge-info"}">${status}</span>` : "";
          const durBadge = typeof dur === "number" ? ` <span class="badge badge-muted">${dur} ms</span>` : "";
          return `<li><span class="mono">[${esc(b.category || "default")}]</span> ${esc(b.message || "")}${statusBadge}${durBadge}</li>`;
        })
        .join("")
    : "<li>No breadcrumbs captured.</li>";

  bodyEl.innerHTML = `
    <div class="stack-col">
      <div class="row-gap">
        <span class="badge badge-${esc(issue.status)}">${esc(issue.status)}</span>
        <button type="button" class="issue-action-btn" data-issue-status="resolved" data-issue-id="${issue.id}" data-issue-rel="${esc(issue.last_release || "")}">Resolve</button>
        <button type="button" class="issue-action-btn" data-issue-status="ignored" data-issue-id="${issue.id}">Ignore</button>
        <button type="button" class="issue-action-btn" data-issue-status="unresolved" data-issue-id="${issue.id}">Reopen</button>
        ${ev?.trace_id ? `<button type="button" class="issue-action-btn" data-open-trace="${esc(ev.trace_id)}">Inspect Trace Logs</button>` : ""}
      </div>
      <div class="meta-strip">
        <span class="meta-pill">env: ${esc(envName)}</span>
        <span class="meta-pill">platform: ${esc(platform)}</span>
        ${rel ? `<span class="meta-pill">release: ${esc(rel)}</span>` : ""}
        ${issue.culprit ? `<span class="meta-pill">culprit: ${esc(issue.culprit)}</span>` : ""}
        ${reqUrl ? `<span class="meta-pill">url: ${esc(reqUrl)}</span>` : ""}
      </div>
      ${diagHtml}
      <h3>Stack Trace</h3>
      <div>${framesHtml || "<p>No stacktrace attached to latest event.</p>"}</div>
      <div class="grid-2">
        <div>
          <h3>Extra Context</h3>
          ${renderKvTable(ev?.payload?.extra, "No extra context attached.")}
        </div>
        <div>
          <h3>Tags</h3>
          ${renderKvTable(ev?.tags, "No tags attached.")}
        </div>
      </div>
      <h3>Breadcrumbs</h3>
      <ul>${crumbsHtml}</ul>
    </div>`;

  document.getElementById("btn-copy-ai-prompt")?.addEventListener("click", () => {
    if (diag?.ai_fix_prompt) {
      void copyToClipboard(
        diag.ai_fix_prompt,
        "AI Fix Prompt copied to clipboard",
        "Clipboard copy blocked; open MCP diagnose_issue instead"
      );
    }
  });
  document.getElementById("btn-copy-search-cmd")?.addEventListener("click", () => {
    if (diag?.search_command) {
      void copyToClipboard(diag.search_command, "Search command copied", "Clipboard copy blocked");
    }
  });

  bodyEl.querySelectorAll<HTMLButtonElement>("[data-issue-status]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.dataset.issueId);
      const newStatus = btn.dataset.issueStatus || "resolved";
      const rel = btn.dataset.issueRel || undefined;
      const prevStatus = state.selectedIssue?.status;
      if (state.selectedIssue && state.selectedIssue.id === id) {
        state.selectedIssue.status = newStatus;
      }
      const inList = state.issues.find((i) => i.id === id);
      if (inList) inList.status = newStatus;
      populateIssueDialog();
      if (state.tab === "issues") renderMainPane();

      const res = await apiFetch<IssueSummary>(
        `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/issues/${id}/`,
        { method: "PUT", body: { status: newStatus, resolved_in_release: rel } }
      );
      if (!res.ok) {
        if (state.selectedIssue && state.selectedIssue.id === id && prevStatus) {
          state.selectedIssue.status = prevStatus;
        }
        if (inList && prevStatus) inList.status = prevStatus;
        populateIssueDialog();
        if (state.tab === "issues") renderMainPane();
        showToast(res.error || "Failed updating status");
      } else {
        showToast(`Issue marked ${newStatus}`);
      }
    });
  });
}

function populateTraceDialog(): void {
  const bodyEl = document.getElementById("dlg-trace-body");
  if (!bodyEl) return;
  bodyEl.innerHTML = `<pre class="snippet-box">${esc(state.traceView ? JSON.stringify(state.traceView, null, 2) : "")}</pre>`;
}

async function performPasskeyLogin(challengeToken?: string): Promise<void> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    showToast("WebAuthn Passkeys are not supported in this browser");
    return;
  }
  const emailVal = (document.getElementById("login-email") as HTMLInputElement | null)?.value?.trim();
  const begin = await apiFetch<any>("/api/auth/passkey/login/begin", {
    method: "POST",
    body: {
      email: emailVal || undefined,
      challenge_token: challengeToken || undefined
    }
  });
  if (!begin.ok || !begin.data) {
    showToast(begin.error || "Failed to start Passkey login");
    return;
  }
  try {
    const opts = begin.data;
    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: b64uToBuf(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout || 120000,
      userVerification: opts.userVerification || "preferred",
      allowCredentials: Array.isArray(opts.allowCredentials)
        ? opts.allowCredentials.map((c: any) => ({ type: "public-key", id: b64uToBuf(c.id) }))
        : []
    };
    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) {
      showToast("Passkey authentication canceled");
      return;
    }
    const resp = cred.response as AuthenticatorAssertionResponse;
    const fin = await apiFetch<any>("/api/auth/passkey/login/finish", {
      method: "POST",
      body: {
        credentialId: cred.id || bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(resp.clientDataJSON),
        authenticatorData: bufToB64u(resp.authenticatorData),
        signature: bufToB64u(resp.signature),
        challenge_token: challengeToken || undefined
      }
    });
    if (!fin.ok) {
      showToast(fin.error || "Passkey rejected");
      return;
    }
    state.mfaChallenge = null;
    await boot();
  } catch (err: any) {
    showToast(err?.message ? String(err.message) : "Error verifying Passkey");
  }
}

function bindAuthHandlers(): void {
  document.getElementById("btn-invite-home")?.addEventListener("click", () => {
    state.inviteToken = null;
    state.inviteInfo = null;
    state.inviteError = null;
    history.replaceState({}, "", "/");
    void boot();
  });

  const inviteForm = document.getElementById("invite-accept-form") as HTMLFormElement | null;
  if (inviteForm && state.inviteToken) {
    inviteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(inviteForm);
      const res = await apiFetch<any>(
        `/api/auth/invites/${encodeURIComponent(state.inviteToken!)}/accept`,
        { method: "POST", body: Object.fromEntries(fd.entries()) }
      );
      if (!res.ok) {
        showToast(res.error || "Failed accepting invitation");
        return;
      }
      state.inviteToken = null;
      state.inviteInfo = null;
      history.replaceState({}, "", "/");
      await boot();
    });
  }

  const setupForm = document.getElementById("setup-form") as HTMLFormElement | null;
  if (setupForm) {
    setupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(setupForm);
      const res = await apiFetch<any>("/api/auth/setup", {
        method: "POST",
        body: Object.fromEntries(fd.entries())
      });
      if (!res.ok) {
        showToast(res.error || "Setup failed");
        return;
      }
      await boot();
    });
  }

  const loginForm = document.getElementById("login-form") as HTMLFormElement | null;
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(loginForm);
      const res = await apiFetch<any>("/api/auth/login", {
        method: "POST",
        body: Object.fromEntries(fd.entries())
      });
      if (!res.ok) {
        showToast(res.error || "Invalid credentials");
        return;
      }
      if (res.data?.mfa_required && res.data?.challenge_token) {
        const methods: string[] = res.data.methods || ["totp"];
        state.mfaChallenge = {
          challenge_token: res.data.challenge_token,
          methods
        };
        state.mfaMethod = methods.includes("totp") ? "totp" : "recovery";
        render();
        return;
      }
      await boot();
    });
  }

  document.getElementById("btn-mfa-tab-totp")?.addEventListener("click", () => {
    state.mfaMethod = "totp";
    render();
  });
  document.getElementById("btn-mfa-tab-rec")?.addEventListener("click", () => {
    state.mfaMethod = "recovery";
    render();
  });
  document.getElementById("btn-mfa-cancel")?.addEventListener("click", () => {
    state.mfaChallenge = null;
    render();
  });
  document.getElementById("btn-mfa-passkey")?.addEventListener("click", () => {
    void performPasskeyLogin(state.mfaChallenge?.challenge_token);
  });
  document.getElementById("btn-passkey-login")?.addEventListener("click", () => {
    void performPasskeyLogin();
  });

  const mfaForm = document.getElementById("mfa-verify-form") as HTMLFormElement | null;
  if (mfaForm && state.mfaChallenge) {
    mfaForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(mfaForm);
      const payload: Record<string, string> = {
        challenge_token: state.mfaChallenge!.challenge_token
      };
      if (fd.get("code")) payload.code = String(fd.get("code"));
      if (fd.get("recovery_code")) payload.recovery_code = String(fd.get("recovery_code"));
      const res = await apiFetch<any>("/api/auth/mfa/verify", { method: "POST", body: payload });
      if (!res.ok) {
        showToast(res.error || "Invalid 2FA code");
        return;
      }
      state.mfaChallenge = null;
      await boot();
    });
  }
}

function bindChromeHandlers(): void {
  document.querySelectorAll<HTMLButtonElement>("#app-chrome [data-tab]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await switchTab(btn.dataset.tab as TabId);
    });
  });

  const orgSel = document.getElementById("org-select") as HTMLSelectElement | null;
  orgSel?.addEventListener("change", () => {
    void switchOrganization(orgSel.value);
  });

  const mobileOrgSel = document.getElementById("mobile-org-select") as HTMLSelectElement | null;
  mobileOrgSel?.addEventListener("change", () => {
    void switchOrganization(mobileOrgSel.value);
  });

  const themeSel = document.getElementById("theme-select") as HTMLSelectElement | null;
  themeSel?.addEventListener("change", () => {
    applyTheme(themeSel.value as "system" | "light" | "dark");
  });

  const performLogout = async () => {
    closeAllDialogs();
    await apiFetch("/api/auth/logout", { method: "POST", body: {} });
    state.needsSetup = false;
    state.tab = "issues";
    state.shieldSubTab = "anti-rea";
    purgeSensitiveClientState(false);
    render();
  };

  document.getElementById("btn-logout")?.addEventListener("click", () => {
    void performLogout();
  });
  document.getElementById("mobile-btn-logout")?.addEventListener("click", () => {
    void performLogout();
  });

  document.getElementById("btn-cmdk")?.addEventListener("click", () => {
    const dlg = document.getElementById("dlg-cmdk") as HTMLDialogElement | null;
    if (dlg) openDialog(dlg);
  });

  document.querySelectorAll<HTMLButtonElement>("[data-cmdk-tab]").forEach((b) => {
    b.addEventListener("click", async () => {
      (document.getElementById("dlg-cmdk") as HTMLDialogElement | null)?.close();
      await switchTab(b.dataset.cmdkTab as TabId);
    });
  });

  document.getElementById("dialogs-root")?.addEventListener("click", (e) => {
    const t = e.target as HTMLElement | null;
    const closeBtn = t?.closest<HTMLElement>("[data-close-dialog]");
    if (closeBtn) {
      closeBtn.closest<HTMLDialogElement>("dialog")?.close();
      return;
    }
    const copyBtn = t?.closest<HTMLElement>("[data-copy-text]");
    if (copyBtn) {
      void copyToClipboard(copyBtn.dataset.copyText || "");
      return;
    }
    const traceBtn = t?.closest<HTMLElement>("[data-open-trace]");
    if (traceBtn?.dataset.openTrace) {
      void openTraceById(traceBtn.dataset.openTrace);
    }
  });

  document.getElementById("btn-apply-filters")?.addEventListener("click", async () => {
    const sel = document.getElementById("filter-status-sel") as HTMLSelectElement | null;
    if (sel) state.issueFilterStatus = sel.value;
    (document.getElementById("dlg-filters") as HTMLDialogElement | null)?.close();
    await loadCurrentTabData();
    renderMainPane();
  });

  const mainPane = document.getElementById("main-pane");
  if (mainPane) bindMainPaneDelegation(mainPane);
}

function openReauthDialog(
  onSuccess: () => Promise<void> | void,
  mfaStepUpRequired = false
): void {
  const dlg = document.getElementById("dlg-reauth") as HTMLDialogElement | null;
  const body = document.getElementById("dlg-reauth-body");
  if (!dlg || !body) return;
  body.innerHTML = `
    <div class="stack-col">
      <div id="dlg-reauth-msg">${
        mfaStepUpRequired
          ? `<div class="selfcheck-strip selfcheck-strip-warn" role="status"><strong>MFA step-up required:</strong> Your account requires a 6-digit TOTP code or a WebAuthn Passkey to confirm this action.</div>`
          : ""
      }</div>
      <form id="reauth-form" class="stack-col">
        <p>This sensitive action requires recent confirmation of your password, 2FA code, or Passkey (valid for 10 minutes).</p>
        <label for="reauth-pw">Current Password
          <input id="reauth-pw" name="password" type="password" autocomplete="current-password" placeholder="Your password">
        </label>
        <label for="reauth-totp">Or TOTP Code (6 digits)
          <input id="reauth-totp" name="totp_code" type="text" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" placeholder="123456">
        </label>
        <button type="submit" autofocus>Confirm Identity</button>
      </form>
      <div class="divider-row">or</div>
      <button type="button" id="btn-reauth-passkey">Verify with Passkey</button>
    </div>`;

  const form = document.getElementById("reauth-form") as HTMLFormElement | null;
  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const pw = String(fd.get("password") || "");
    const totp = String(fd.get("totp_code") || "").trim();
    const res = await apiFetch("/api/auth/reauth", {
      method: "POST",
      body: {
        password: pw || undefined,
        totp_code: totp || undefined
      }
    });
    if (!res.ok) {
      if (res.code === "mfa_step_up_required") {
        const msgBox = document.getElementById("dlg-reauth-msg");
        if (msgBox) {
          msgBox.innerHTML = `<div class="selfcheck-strip selfcheck-strip-warn" role="status"><strong>MFA step-up required:</strong> Password alone is not sufficient for MFA-enabled accounts. Enter a 6-digit TOTP code or click "Verify with Passkey".</div>`;
        }
        showToast("MFA step-up required: use TOTP code or Passkey");
        return;
      }
      showToast(res.error || "Identity confirmation failed");
      return;
    }
    dlg.close();
    await onSuccess();
  });

  document.getElementById("btn-reauth-passkey")?.addEventListener("click", async () => {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showToast("WebAuthn Passkeys are not supported in this browser");
      return;
    }
    const begin = await apiFetch<any>("/api/auth/reauth/passkey/begin", { method: "POST", body: {} });
    if (!begin.ok || !begin.data) {
      showToast(begin.error || "Failed to start Passkey confirmation");
      return;
    }
    try {
      const opts = begin.data;
      const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: b64uToBuf(opts.challenge),
        rpId: opts.rpId,
        timeout: opts.timeout || 120000,
        userVerification: opts.userVerification || "preferred",
        allowCredentials: Array.isArray(opts.allowCredentials)
          ? opts.allowCredentials.map((c: any) => ({ type: "public-key", id: b64uToBuf(c.id) }))
          : []
      };
      const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!cred) {
        showToast("Passkey confirmation canceled");
        return;
      }
      const resp = cred.response as AuthenticatorAssertionResponse;
      const fin = await apiFetch("/api/auth/reauth/passkey/finish", {
        method: "POST",
        body: {
          credentialId: cred.id || bufToB64u(cred.rawId),
          clientDataJSON: bufToB64u(resp.clientDataJSON),
          authenticatorData: bufToB64u(resp.authenticatorData),
          signature: bufToB64u(resp.signature)
        }
      });
      if (!fin.ok) {
        showToast(fin.error || "Passkey confirmation failed");
        return;
      }
      dlg.close();
      await onSuccess();
    } catch (err: any) {
      showToast(err?.message ? String(err.message) : "Error verifying Passkey");
    }
  });

  openDialog(dlg);
}

const CONNECT_STACK_TABS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "ai", label: "AI Auto-Setup (1-Prompt)" },
  { id: "web", label: "HTML / Web (1 Tag)" },
  { id: "cli", label: "CLI init" },
  { id: "wrap", label: "Zero Code (wrap/pipe)" },
  { id: "node", label: "Node / Next / Vite" },
  { id: "python", label: "Python" },
  { id: "php", label: "PHP / Laravel" },
  { id: "otlp", label: "Go / Rust / OTLP" }
];

const AI_STACK_OPTIONS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "auto", label: "Auto-detect" },
  { id: "web", label: "Web / SPA" },
  { id: "node", label: "Node / Next" },
  { id: "rust", label: "Rust" },
  { id: "python", label: "Python" },
  { id: "laravel", label: "Laravel / PHP" },
  { id: "go", label: "Go" }
];

async function ensureProjectAiBlueprint(proj: Project, stack: string): Promise<void> {
  const key = `${proj.id}:${stack}`;
  if (state.connectAiCache[key] || !state.orgSlug) return;
  const res = await apiFetch<AiBlueprintResponse>(
    `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/ai-blueprint/?stack=${encodeURIComponent(stack)}`
  );
  if (res.ok && res.data) {
    state.connectAiCache[key] = res.data;
    if (
      state.connectProjectId === proj.id &&
      state.connectStackTab === "ai" &&
      state.connectAiStack === stack
    ) {
      renderConnectAppBody();
    }
  }
}

function buildConnectSnippet(
  proj: Project,
  stack: string
): { heading: string; note: string; code: string; dsn: string } {
  const origin = publicOrigin();
  const key = proj.dsn_public_key || "<PUBLIC_KEY>";
  const dsn = formatProjectDsn(proj, "<PUBLIC_KEY>");
  const tunnelPath = proj.tunnel_slug ? `${origin}/t/${proj.tunnel_slug}` : "";

  const attrs: string[] = [`src="${origin}/sdk/bugfinder-mini.js"`, `data-dsn="${dsn}"`];
  if (state.connectOptTunnel && tunnelPath) {
    attrs.push(`data-tunnel="${tunnelPath}"`);
  }
  if (state.connectOptShield) {
    attrs.push(`data-shield="detect"`);
    if (state.connectOptSri && state.sdkMeta?.shield_sdk_sri) {
      attrs.push(`data-shield-sri="${state.sdkMeta.shield_sdk_sri}"`);
    }
  }
  if (state.connectOptFetch) {
    attrs.push(`data-capture-fetch="true"`, `data-capture-console="error"`);
  }
  if (state.connectOptSri && state.sdkMeta?.mini_sdk_sri) {
    attrs.push(`integrity="${state.sdkMeta.mini_sdk_sri}"`);
  }
  attrs.push(`crossorigin="anonymous"`, `async`);
  const webTag = `<script\n  ${attrs.join("\n  ")}></script>`;

  if (stack === "cli") {
    return {
      heading: "Auto-configure in terminal (1 command)",
      note: "Detects Next.js, Vite, Node, Laravel, PHP, Python, Go, Rust, or HTML, writes .env (0600), and installs a zero-dep stdlib connector.",
      dsn,
      code: `# Run inside your project directory (zero external packages):\nbugfinder init --dsn "${dsn}"\n\n# Optional: use official @sentry/* / sentry-sdk instead of stdlib connector:\nbugfinder init --dsn "${dsn}" --sdk sentry`
    };
  }
  if (stack === "wrap") {
    return {
      heading: "Zero code changes (wrap / pipe)",
      note: "Wraps stdout/stderr, groups tracebacks into Issues, scrubs secrets locally, and preserves the original exit code.",
      dsn,
      code: `# Wrap any server, worker, or CLI script:\nbugfinder wrap --dsn "${dsn}" -- node server.js\n\n# Or pipe from cron / systemd / shell pipelines:\n./my-job.sh 2>&1 | bugfinder pipe --dsn "${dsn}" --service my-job`
    };
  }
  if (stack === "node") {
    return {
      heading: "Node.js / Next.js / Vite",
      note: "Paste the script tag in your frontend <head> (index.html / app/layout.tsx) and load the zero-dep backend connector.",
      dsn,
      code: `// 1) Browser (index.html or Next <head>):\n${webTag}\n\n// 2) Backend Node 18+ (run: bugfinder init --dsn "${dsn}"):\nimport "./bugfinder.mjs"; // or use @sentry/node with SENTRY_DSN`
    };
  }
  if (stack === "python") {
    return {
      heading: "Python (FastAPI / Django / Flask / Scripts)",
      note: "Use the zero-dep stdlib connector (`import bugfinder_client`) or official `sentry-sdk`.",
      dsn,
      code: `# Generates bugfinder_client.py + .env (0 pip dependencies):\nbugfinder init --dsn "${dsn}" --stack python\n\n# Or with official sentry-sdk:\nimport sentry_sdk\nsentry_sdk.init(dsn="${dsn}", environment="production")`
    };
  }
  if (stack === "php") {
    return {
      heading: "PHP / Laravel (Drop-in GlitchTip + Sentry)",
      note: "Compatible with sentry-laravel, GlitchTip SDKs, or standalone bugfinder.php without Composer dependencies.",
      dsn,
      code: `# .env (or run: bugfinder init --dsn "${dsn}" --stack laravel)\nGLITCHTIP_ENABLED=true\nGLITCHTIP_DSN=${dsn}\nGLITCHTIP_API_URL=${origin}\nGLITCHTIP_ORGANIZATION=${state.orgSlug}\n\n# Pure PHP without Composer:\nrequire_once __DIR__ . '/bugfinder.php';`
    };
  }
  if (stack === "otlp") {
    return {
      heading: "Go, Rust & OpenTelemetry OTLP/HTTP + Docker Sidecar",
      note: "Send OTLP JSON/Protobuf logs directly to /otlp/v1/logs or wrap your binary with `bugfinder wrap`.",
      dsn,
      code: `# Direct OTLP HTTP/JSON ingest:\ncurl -X POST "${origin}/api/${proj.id}/otlp/v1/logs" \\\n  -H "Authorization: Bearer ${key}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"resourceLogs":[]}'\n\n# Go / Rust CLI wrapper with zero code edits:\nbugfinder wrap --dsn "${dsn}" -- ./target/release/app`
    };
  }
  return {
    heading: "Paste this 1 tag inside <head> (0 inline JS, CSP compatible)",
    note: "Auto-initializes global errors, Promise rejections, and click breadcrumbs via data-* attributes.",
    dsn,
    code: webTag
  };
}

function updateConnectLiveDom(): void {
  const box = document.getElementById("connect-live-status");
  if (!box) return;
  const connected = state.connectLiveState === "connected";
  box.className = connected ? "connect-live-bar connect-live-ok" : "connect-live-bar";
  const msg = connected
    ? `Connected! Live event received (${state.connectLiveDetail || "OK"})`
    : "Waiting for first real-time event via SSE...";
  box.innerHTML = `
    <div class="row-gap">
      <span class="badge ${connected ? "badge-ok" : "badge-warn"}">${connected ? "Connected" : "Waiting"}</span>
      <span>${esc(msg)}</span>
    </div>`;
}

function startConnectSse(projId: number): void {
  stopConnectSse();
  if (!state.orgSlug) return;
  const url = `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/logs/stream?project=${projId}`;
  connectSse = new EventSource(url);
  const handleEv = (ev: MessageEvent) => {
    try {
      const parsed = JSON.parse(ev.data);
      if (parsed.project_id && Number(parsed.project_id) !== projId) return;
      state.connectLiveState = "connected";
      const label = parsed.title_or_body || parsed.level || "event";
      state.connectLiveDetail = `${String(label).slice(0, 72)} · ${new Date().toLocaleTimeString()}`;
      updateConnectLiveDom();
      if (state.tab === "issues") {
        void fetchIssuesPage(false).then(() => renderMainPane());
      }
    } catch {}
  };
  connectSse.addEventListener("issue", handleEv);
  connectSse.addEventListener("log", handleEv);
  connectSse.addEventListener("error", () => {
    stopConnectSse();
  });
}

function renderConnectAppBody(): void {
  const bodyEl = document.getElementById("dlg-connect-body");
  const titleEl = document.getElementById("dlg-connect-title");
  if (!bodyEl) return;
  const proj =
    state.projects.find((p) => p.id === state.connectProjectId) || state.projects[0] || null;
  if (!proj) {
    bodyEl.innerHTML = `<p>Create a project first in the Projects &amp; SDK tab.</p>`;
    return;
  }
  state.connectProjectId = proj.id;
  if (titleEl) {
    titleEl.textContent = `Connect App — ${proj.name}`;
  }

  const info = buildConnectSnippet(proj, state.connectStackTab);
  const aiKey = `${proj.id}:${state.connectAiStack}`;
  const aiBp = state.connectAiCache[aiKey] || null;
  if (state.connectStackTab === "ai" && !aiBp) {
    void ensureProjectAiBlueprint(proj, state.connectAiStack);
  }
  const tabsHtml = CONNECT_STACK_TABS.map(
    (t) =>
      `<button type="button" class="subtab-btn" role="tab" aria-selected="${
        state.connectStackTab === t.id ? "true" : "false"
      }" data-connect-tab="${t.id}">${esc(t.label)}</button>`
  ).join("");

  const aiControlsHtml =
    state.connectStackTab === "ai"
      ? `
        <div class="row-gap">
          <span class="badge badge-ok">Autonomous 1-Prompt</span>
          ${AI_STACK_OPTIONS.map(
            (opt) =>
              `<button type="button" class="subtab-btn" aria-selected="${
                state.connectAiStack === opt.id ? "true" : "false"
              }" data-ai-stack="${opt.id}">${esc(opt.label)}</button>`
          ).join("")}
        </div>`
      : "";

  const togglesHtml =
    state.connectStackTab === "web" || state.connectStackTab === "node"
      ? `
        <div class="connect-toggle-grid">
          <label class="check-row" for="chk-connect-tunnel">
            <input id="chk-connect-tunnel" type="checkbox" ${state.connectOptTunnel ? "checked" : ""}>
            <span>Anti-AdBlock Tunnel ${proj.tunnel_slug ? `(/t/${esc(proj.tunnel_slug)})` : "(enable on check)"}</span>
          </label>
          <label class="check-row" for="chk-connect-shield">
            <input id="chk-connect-shield" type="checkbox" ${state.connectOptShield ? "checked" : ""}>
            <span>Anti-REA Shield (detect)</span>
          </label>
          <label class="check-row" for="chk-connect-fetch">
            <input id="chk-connect-fetch" type="checkbox" ${state.connectOptFetch ? "checked" : ""}>
            <span>Capture fetch 5xx + console.error</span>
          </label>
          <label class="check-row" for="chk-connect-sri">
            <input id="chk-connect-sri" type="checkbox" ${state.connectOptSri ? "checked" : ""} ${
              state.sdkMeta?.mini_sdk_sri ? "" : "disabled"
            }>
            <span>SRI Integrity (sha384)</span>
          </label>
        </div>`
      : "";

  const isConnected = state.connectLiveState === "connected";
  const liveMsg = isConnected
    ? `Connected! Live event received (${state.connectLiveDetail || "OK"})`
    : "Waiting for first real-time event via SSE...";

  const activeHeading =
    state.connectStackTab === "ai"
      ? "Paste this 1-Prompt into your AI coding agent (auto-wires all endpoints, WAF, maps & check)"
      : info.heading;
  const activeNote =
    state.connectStackTab === "ai"
      ? `Includes stealth proxy routes (/_obs/*), CSP nonce + SRI sha384, backend traces/SQLSTATE, Edge WAF + ETag blocklist, private SourceMaps, MCP, and final verification.`
      : info.note;
  const activeCode =
    state.connectStackTab === "ai"
      ? aiBp?.prompt || "Generating project AI blueprint..."
      : info.code;
  const checkCmd =
    aiBp?.check_command ||
    `bugfinder check --dsn "${info.dsn}" --app-url "https://app.example.com"`;

  bodyEl.innerHTML = `
    <div class="stack-col">
      <div class="row-gap">
        <span class="badge badge-muted">${esc(proj.platform)}</span>
        <span class="mono">DSN: ${esc(info.dsn)}</span>
        <button type="button" data-copy-text="${esc(info.dsn)}">Copy DSN</button>
      </div>
      <div class="subtabs" role="tablist" aria-label="Integration Stack">${tabsHtml}</div>
      ${aiControlsHtml}
      ${togglesHtml}
      <div class="connect-snippet-head">
        <strong>${esc(activeHeading)}</strong>
        <button type="button" data-copy-text="${esc(activeCode)}">${
          state.connectStackTab === "ai" ? "Copy AI Prompt" : "Copy Snippet"
        }</button>
      </div>
      <p>${esc(activeNote)}</p>
      <pre class="snippet-box">${esc(activeCode)}</pre>
      <div class="connect-snippet-head">
        <strong>Verification Shell (run after integration to confirm all 7 layers)</strong>
        <button type="button" data-copy-text="${esc(checkCmd)}">Copy Check Command</button>
      </div>
      <pre class="snippet-box">${esc(checkCmd)}</pre>
      <div id="connect-live-status" class="${
        isConnected ? "connect-live-bar connect-live-ok" : "connect-live-bar"
      }" role="status" aria-live="polite">
        <div class="row-gap">
          <span class="badge ${isConnected ? "badge-ok" : "badge-warn"}">${
            isConnected ? "Connected" : "Waiting"
          }</span>
          <span>${esc(liveMsg)}</span>
        </div>
      </div>
      <div class="row-gap">
        <button type="button" id="btn-connect-test-event" data-primary-cta="true" ${
          state.connectSendingTest ? "disabled" : ""
        }>${state.connectSendingTest ? "Sending test event..." : "Send Test Event Now"}</button>
      </div>
    </div>`;

  bodyEl.querySelectorAll<HTMLButtonElement>("[data-connect-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.connectStackTab = btn.dataset.connectTab || "ai";
      renderConnectAppBody();
    });
  });

  bodyEl.querySelectorAll<HTMLButtonElement>("[data-ai-stack]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.connectAiStack = btn.dataset.aiStack || "auto";
      renderConnectAppBody();
    });
  });

  document.getElementById("chk-connect-tunnel")?.addEventListener("change", async (e) => {
    const chk = e.currentTarget as HTMLInputElement;
    if (chk.checked && !proj.tunnel_slug) {
      chk.disabled = true;
      const res = await apiFetch<{ tunnel_slug?: string }>(
        `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/tunnel/`,
        { method: "POST", body: {} }
      );
      if (res.ok) {
        await loadCurrentTabData();
        const refreshed = state.projects.find((p) => p.id === proj.id);
        state.connectOptTunnel = Boolean(refreshed?.tunnel_slug);
        showToast("Anti-AdBlock tunnel enabled");
        renderMainPane();
      } else {
        state.connectOptTunnel = false;
        showToast(res.error || "Failed enabling tunnel");
      }
    } else {
      state.connectOptTunnel = chk.checked;
    }
    renderConnectAppBody();
  });

  document.getElementById("chk-connect-shield")?.addEventListener("change", (e) => {
    state.connectOptShield = (e.currentTarget as HTMLInputElement).checked;
    renderConnectAppBody();
  });

  document.getElementById("chk-connect-fetch")?.addEventListener("change", (e) => {
    state.connectOptFetch = (e.currentTarget as HTMLInputElement).checked;
    renderConnectAppBody();
  });

  document.getElementById("chk-connect-sri")?.addEventListener("change", (e) => {
    state.connectOptSri = (e.currentTarget as HTMLInputElement).checked;
    renderConnectAppBody();
  });

  document.getElementById("btn-connect-test-event")?.addEventListener("click", async () => {
    state.connectSendingTest = true;
    const btn = document.getElementById("btn-connect-test-event") as HTMLButtonElement | null;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Sending test event...";
    }
    const res = await apiFetch<{ ok: boolean; event_id?: string }>(
      `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/test-event/`,
      { method: "POST", body: {} }
    );
    state.connectSendingTest = false;
    if (!res.ok) {
      showToast(res.error || "Failed sending test event");
      renderConnectAppBody();
      return;
    }
    showToast("Test event sent!");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Send Test Event Now";
    }
  });
}

async function openConnectAppModal(projectId?: number): Promise<void> {
  if (!state.sdkMeta) {
    await refreshSdkMeta();
  }
  const target =
    state.projects.find((p) => p.id === projectId) || state.projects[0] || null;
  if (!target) {
    showToast("Create a project first");
    await switchTab("projects");
    return;
  }
  state.connectProjectId = target.id;
  state.connectOptTunnel = Boolean(target.tunnel_slug);
  state.connectLiveState = "waiting";
  state.connectLiveDetail = "";
  state.connectSendingTest = false;
  renderConnectAppBody();
  startConnectSse(target.id);
  const dlg = document.getElementById("dlg-connect-app") as HTMLDialogElement | null;
  if (dlg) openDialog(dlg);
}

function bindMainPaneDelegation(mainPane: HTMLElement): void {
  if (mainPane.dataset.bfDelegated === "1") return;
  mainPane.dataset.bfDelegated = "1";
  const orgUrl = (suffix: string) =>
    `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/${suffix}`;

  mainPane.addEventListener("click", async (e) => {
    const t = e.target as HTMLElement | null;
    if (!t) return;

    const copyBtn = t.closest<HTMLElement>("[data-copy-text]");
    if (copyBtn) {
      void copyToClipboard(copyBtn.dataset.copyText || "");
      return;
    }
    const traceBtn = t.closest<HTMLElement>("[data-open-trace]");
    if (traceBtn?.dataset.openTrace) {
      await openTraceById(traceBtn.dataset.openTrace);
      return;
    }

    const btn = t.closest<HTMLButtonElement>("button");
    if (!btn) return;

    if (btn.dataset.routeSort) {
      const key = btn.dataset.routeSort as RouteSortKey;
      if (state.routeSortKey === key) {
        state.routeSortDir = state.routeSortDir === "asc" ? "desc" : "asc";
      } else {
        state.routeSortKey = key;
        state.routeSortDir = key === "method" || key === "path" || key === "zone" ? "asc" : "desc";
      }
      renderMainPane();
      document.querySelector<HTMLButtonElement>(`[data-route-sort="${key}"]`)?.focus();
      return;
    }
    if (btn.dataset.routeIssues) {
      // Exact route culprit prefix "<METHOD> <path> (" scoped to the selected project.
      state.issueSearch = "";
      state.issueRouteLabel = btn.dataset.routeIssues;
      state.issueCulpritPrefix = `${btn.dataset.routeIssues} (`;
      state.issueProjectId = state.projects.find((pr) => pr.slug === state.routeProject)?.id ?? null;
      state.issueFilterStatus = "unresolved";
      await switchTab("issues");
      return;
    }
    if (btn.dataset.openIssue) {
      const id = Number(btn.dataset.openIssue);
      state.selectedIssue = state.issues.find((i) => i.id === id) || null;
      const evRes = await apiFetch<IssueEventDetail>(orgUrl(`issues/${id}/events/latest/`));
      state.selectedIssueEvent = evRes.ok ? evRes.data : null;
      populateIssueDialog();
      const dlg = document.getElementById("dlg-issue") as HTMLDialogElement | null;
      if (dlg) openDialog(dlg);
      return;
    }
    if (btn.dataset.pingMonitor) {
      await mutateWithReauth(
        orgUrl(`heartbeat_check/${encodeURIComponent(btn.dataset.pingMonitor)}/`),
        { method: "POST", body: {} },
        "Heartbeat recorded (UP)",
        { failMsg: "Ping failed" }
      );
      return;
    }
    if (btn.dataset.delMonitor) {
      await mutateWithReauth(
        orgUrl(`monitors/${encodeURIComponent(btn.dataset.delMonitor)}/`),
        { method: "DELETE" },
        "Monitor deleted",
        { failMsg: "Failed deleting monitor" }
      );
      return;
    }
    if (btn.dataset.testAlert) {
      const res = await apiFetch(
        orgUrl(`alerts/${encodeURIComponent(btn.dataset.testAlert)}/test/`),
        { method: "POST", body: {} }
      );
      showToast(res.ok ? "Test alert dispatched" : res.error || "Alert dispatch failed");
      return;
    }
    if (btn.dataset.delAlert) {
      await mutateWithReauth(
        orgUrl(`alerts/${encodeURIComponent(btn.dataset.delAlert)}/`),
        { method: "DELETE" },
        "Alert rule deleted",
        { failMsg: "Failed deleting alert rule" }
      );
      return;
    }
    if (btn.dataset.enableTunnel) {
      await mutateWithReauth(
        `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(btn.dataset.enableTunnel)}/tunnel/`,
        { method: "POST", body: {} },
        "Anti-AdBlock tunnel enabled",
        { failMsg: "Tunnel update failed" }
      );
      return;
    }
    if (btn.dataset.openProjSettings) {
      openProjectSettingsDialog(Number(btn.dataset.openProjSettings));
      return;
    }
    if (btn.dataset.connectApp) {
      await openConnectAppModal(Number(btn.dataset.connectApp));
      return;
    }
    if (btn.dataset.openProjKeys) {
      await openProjectKeysDialog(Number(btn.dataset.openProjKeys));
      return;
    }
    if (btn.dataset.delMember) {
      await mutateWithReauth(
        orgUrl(`members/${Number(btn.dataset.delMember)}/`),
        { method: "DELETE" },
        "Member removed",
        { failMsg: "Failed removing member" }
      );
      return;
    }
    if (btn.dataset.delInvite) {
      await mutateWithReauth(
        orgUrl(`invitations/${encodeURIComponent(btn.dataset.delInvite)}/`),
        { method: "DELETE" },
        "Invitation revoked",
        { failMsg: "Failed revoking invitation" }
      );
      return;
    }
    if (btn.dataset.delToken) {
      await mutateWithReauth(
        `/api/0/api-tokens/${encodeURIComponent(btn.dataset.delToken)}/`,
        { method: "DELETE" },
        "API token revoked",
        { failMsg: "Token revoke failed" }
      );
      return;
    }
    if (btn.dataset.shieldSubtab) {
      state.shieldSubTab = (btn.dataset.shieldSubtab as ShieldSubTab) || "anti-rea";
      await loadCurrentTabData();
      renderMainPane();
      return;
    }
    if (btn.dataset.delPasskey) {
      await mutateWithReauth(
        `/api/auth/passkeys/${Number(btn.dataset.delPasskey)}`,
        { method: "DELETE" },
        "Passkey removed",
        { failMsg: "Failed removing Passkey", refreshSelfCheck: true }
      );
      return;
    }
    if (btn.dataset.revokeSession) {
      await mutateWithReauth(
        `/api/auth/sessions/${Number(btn.dataset.revokeSession)}`,
        { method: "DELETE" },
        "Session revoked",
        { failMsg: "Failed revoking session" }
      );
      return;
    }
    if (btn.dataset.delQuarantine) {
      await mutateWithReauth(
        orgUrl(`shield/quarantine/${Number(btn.dataset.delQuarantine)}/`),
        { method: "DELETE" },
        "Quarantine released",
        { failMsg: "Failed releasing quarantine" }
      );
      return;
    }

    switch (btn.id) {
      case "btn-empty-connect-app":
        await openConnectAppModal(state.projects[0]?.id);
        break;
      case "btn-empty-go-projects":
        await switchTab("projects");
        break;
      case "btn-refresh-issues": {
        const inp = document.getElementById("issue-search-input") as HTMLInputElement | null;
        if (inp) state.issueSearch = inp.value;
        await fetchIssuesPage(false);
        renderMainPane();
        break;
      }
      case "btn-load-more-issues":
        await fetchIssuesPage(true);
        renderMainPane();
        break;
      case "btn-open-issue-filters": {
        const sel = document.getElementById("filter-status-sel") as HTMLSelectElement | null;
        if (sel) sel.value = state.issueFilterStatus;
        const dlg = document.getElementById("dlg-filters") as HTMLDialogElement | null;
        if (dlg) openDialog(dlg);
        break;
      }
      case "btn-toggle-live":
        toggleLiveTail();
        break;
      case "btn-search-logs": {
        const inp = document.getElementById("log-search-input") as HTMLInputElement | null;
        const sel = document.getElementById("log-level-select") as HTMLSelectElement | null;
        if (inp) state.logSearch = inp.value;
        if (sel) state.logLevelFilter = sel.value;
        if (state.liveTailOn) {
          stopLiveTail();
          state.liveEntries = [];
          toggleLiveTail();
        } else {
          await fetchLogsPage(false);
          renderMainPane();
        }
        break;
      }
      case "btn-load-more-logs":
        await fetchLogsPage(true);
        renderMainPane();
        break;
      case "btn-clear-route-filter":
        state.issueCulpritPrefix = "";
        state.issueRouteLabel = "";
        state.issueProjectId = null;
        await fetchIssuesPage(false);
        renderMainPane();
        break;
      case "btn-refresh-routes":
        await fetchRoutes();
        renderMainPane();
        break;
      case "btn-refresh-perf":
        await loadCurrentTabData();
        renderMainPane();
        break;
      case "btn-new-monitor":
        openCreateDialog("monitor");
        break;
      case "btn-new-alert":
        openCreateDialog("alert");
        break;
      case "btn-new-project":
        openCreateDialog("project");
        break;
      case "btn-add-member":
        openCreateDialog("member");
        break;
      case "btn-create-invite-link":
        openCreateDialog("invite");
        break;
      case "btn-create-token":
        openCreateDialog("token");
        break;
      case "btn-refresh-selfcheck":
        await refreshSelfCheck();
        showToast("Diagnostics refreshed");
        syncSelfCheckSlots();
        break;
      case "btn-run-self-probe": {
        state.probeRunning = true;
        renderMainPane();
        const res = await apiFetch<SelfProbeResult>(orgUrl("self-check/probe/"), {
          method: "POST",
          body: { send_test_log: true }
        });
        state.probeRunning = false;
        if (res.ok && res.data) {
          state.lastProbe = res.data;
          state.selfCheck = res.data.report;
          showToast(res.data.ok ? "E2E self-test passed" : "E2E self-test reported failures");
        } else {
          showToast(res.error || "Failed running E2E self-test");
        }
        syncSelfCheckSlots();
        break;
      }
      case "btn-ack-selfcheck": {
        state.localSelfErrors = [];
        const res = await apiFetch<SelfCheckReport>(orgUrl("self-check/ack/"), {
          method: "POST",
          body: { clear: true }
        });
        if (res.ok && res.data) {
          state.selfCheck = res.data;
          showToast("Internal errors acknowledged & cleared");
        } else {
          showToast(res.error || "Failed clearing internal errors");
        }
        syncSelfCheckSlots();
        break;
      }
      case "btn-refresh-shield":
        await loadCurrentTabData();
        renderMainPane();
        showToast("Security status refreshed");
        break;
      case "btn-totp-enroll": {
        const res = await apiFetch<{ secret_b32: string; otpauth_uri: string; qr_svg: string }>(
          "/api/auth/mfa/totp/enroll",
          { method: "POST", body: {} }
        );
        if (!res.ok || !res.data) {
          showToast(res.error || "Failed generating 2FA QR code");
          return;
        }
        state.totpEnrollData = res.data;
        state.recoveryCodes = null;
        renderMainPane();
        break;
      }
      case "btn-totp-disable":
        await mutateWithReauth("/api/auth/mfa/totp/disable", { method: "POST", body: {} }, "2FA disabled", {
          failMsg: "Failed disabling 2FA",
          refreshSelfCheck: true,
          onSuccess: () => {
            state.recoveryCodes = null;
          }
        });
        break;
      case "btn-regen-recovery":
        await mutateWithReauth<{ recovery_codes: string[] }>(
          "/api/auth/mfa/recovery/regenerate",
          { method: "POST", body: {} },
          "New recovery codes generated",
          {
            failMsg: "Failed regenerating recovery codes",
            onSuccess: (data) => {
              if (data?.recovery_codes) state.recoveryCodes = data.recovery_codes;
            }
          }
        );
        break;
      case "btn-revoke-other-sessions":
        await mutateWithReauth(
          "/api/auth/sessions/revoke-others",
          { method: "POST", body: {} },
          "Other sessions revoked",
          { failMsg: "Failed revoking sessions" }
        );
        break;
      case "btn-verify-audit": {
        const res = await apiFetch<AuditVerifyResult>(orgUrl("audit-logs/verify/"));
        if (res.ok && res.data) {
          state.auditVerify = res.data;
          renderMainPane();
          showToast(res.data.valid ? "SHA-256 chain valid & intact" : "Tampering detected in audit trail!");
        } else {
          showToast(res.error || "Failed verifying integrity");
        }
        break;
      }
      case "btn-shield-settings": {
        const pid = state.shieldProjectFilter ?? state.projects[0]?.id;
        if (pid) openProjectSettingsDialog(pid);
        break;
      }
    }
  });

  mainPane.addEventListener("change", async (e) => {
    const el = e.target as HTMLSelectElement | null;
    if (!el) return;
    if (el.id === "route-project-select") {
      state.routeProject = el.value;
      state.routeZone = "";
      await fetchRoutes();
      renderMainPane();
      document.getElementById("route-project-select")?.focus();
    } else if (el.id === "route-period-select") {
      state.routePeriod = (["24h", "7d", "30d"].includes(el.value) ? el.value : "24h") as RoutePeriod;
      await fetchRoutes();
      renderMainPane();
      document.getElementById("route-period-select")?.focus();
    } else if (el.id === "route-zone-select") {
      state.routeZone = el.value;
      renderMainPane();
      document.getElementById("route-zone-select")?.focus();
    } else if (el.id === "route-only-errors") {
      state.routeOnlyErrors = (e.target as HTMLInputElement).checked;
      renderMainPane();
      document.getElementById("route-only-errors")?.focus();
    } else if (el.id === "route-only-notest") {
      state.routeOnlyNoTest = (e.target as HTMLInputElement).checked;
      renderMainPane();
      document.getElementById("route-only-notest")?.focus();
    } else if (el.id === "issue-sort-select") {
      state.issueSort = (el.value as "date" | "freq" | "new") || "date";
      await fetchIssuesPage(false);
      renderMainPane();
    } else if (el.id === "shield-project-filter") {
      state.shieldProjectFilter = el.value ? Number(el.value) : null;
      await loadCurrentTabData();
      renderMainPane();
    } else if (el.dataset.memberRole) {
      const uid = Number(el.dataset.memberRole);
      await mutateWithReauth<MemberItem>(
        orgUrl(`members/${uid}/`),
        { method: "PUT", body: { role: el.value } },
        "Member role updated",
        {
          failMsg: "Failed updating member role",
          onFailure: async () => {
            await loadCurrentTabData();
            renderMainPane();
          }
        }
      );
    }
  });

  mainPane.addEventListener("keydown", async (e) => {
    const el = e.target as HTMLInputElement | null;
    if (el?.id === "issue-search-input" && e.key === "Enter") {
      state.issueSearch = el.value;
      await fetchIssuesPage(false);
      renderMainPane();
    }
  });

  mainPane.addEventListener("submit", async (e) => {
    const form = e.target as HTMLFormElement | null;
    if (!form) return;
    e.preventDefault();

    if (form.id === "totp-confirm-form") {
      const code = (document.getElementById("totp-confirm-code") as HTMLInputElement | null)?.value || "";
      const res = await apiFetch<{ ok: boolean; recovery_codes: string[] }>(
        "/api/auth/mfa/totp/confirm",
        { method: "POST", body: { code } }
      );
      if (!res.ok || !res.data) {
        showToast(res.error || "Invalid 2FA code");
        return;
      }
      state.totpEnrollData = null;
      state.recoveryCodes = res.data.recovery_codes;
      showToast("2FA authentication enabled!");
      await Promise.all([loadCurrentTabData(), refreshSelfCheck()]);
      renderMainPane();
    } else if (form.id === "passkey-reg-form") {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        showToast("WebAuthn Passkeys are not supported in this browser");
        return;
      }
      const name =
        (document.getElementById("passkey-name-input") as HTMLInputElement | null)?.value?.trim() ||
        "Security Passkey";
      const begin = await apiFetch<any>("/api/auth/passkey/register/begin", { method: "POST", body: {} });
      if (!begin.ok || !begin.data) {
        showToast(begin.error || "Failed starting Passkey registration");
        return;
      }
      try {
        const o = begin.data;
        const publicKey: PublicKeyCredentialCreationOptions = {
          challenge: b64uToBuf(o.challenge),
          rp: o.rp,
          user: { ...o.user, id: b64uToBuf(o.user.id) },
          pubKeyCredParams: o.pubKeyCredParams,
          excludeCredentials: Array.isArray(o.excludeCredentials)
            ? o.excludeCredentials.map((c: any) => ({ type: "public-key", id: b64uToBuf(c.id) }))
            : [],
          timeout: o.timeout || 120000,
          authenticatorSelection: o.authenticatorSelection,
          attestation: "none"
        };
        const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
        if (!cred) {
          showToast("Passkey registration canceled");
          return;
        }
        const resp = cred.response as AuthenticatorAttestationResponse;
        const fin = await apiFetch("/api/auth/passkey/register/finish", {
          method: "POST",
          body: {
            name,
            clientDataJSON: bufToB64u(resp.clientDataJSON),
            attestationObject: bufToB64u(resp.attestationObject)
          }
        });
        if (!fin.ok) {
          showToast(fin.error || "Failed saving Passkey");
          return;
        }
        showToast("Passkey registered!");
        await Promise.all([loadCurrentTabData(), refreshSelfCheck()]);
        renderMainPane();
      } catch (err: any) {
        showToast(err?.message ? String(err.message) : "Error registering Passkey");
      }
    } else if (form.id === "pw-change-form") {
      const fd = new FormData(form);
      const res = await apiFetch<{ ok: boolean; csrf_token?: string }>("/api/auth/password/change", {
        method: "POST",
        body: Object.fromEntries(fd.entries())
      });
      if (!res.ok) {
        showToast(res.error || "Failed updating password");
        return;
      }
      if (res.data?.csrf_token) setCsrfToken(res.data.csrf_token);
      form.reset();
      showToast("Password changed and other sessions revoked");
      await loadCurrentTabData();
      renderMainPane();
    } else if (form.id === "org-sec-form") {
      const payload: OrgSecuritySettings = {
        scrub_ip_addresses: (document.getElementById("org-sec-ip") as HTMLInputElement | null)?.checked ?? false,
        require_mfa_for_admins: (document.getElementById("org-sec-mfa") as HTMLInputElement | null)?.checked ?? false,
        event_throttle_rate: Math.min(
          100,
          Math.max(0, Number((document.getElementById("org-sec-throttle") as HTMLInputElement | null)?.value || 0))
        )
      };
      await mutateWithReauth<OrgSecuritySettings>(
        orgUrl("security-settings/"),
        { method: "PUT", body: payload },
        "Security policies saved",
        {
          failMsg: "Failed saving organization policies",
          onSuccess: (data) => {
            if (data) state.orgSecurity = data;
          }
        }
      );
    }
  });
}

function splitFilterList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function openProjectSettingsDialog(projectId: number): void {
  const proj = state.projects.find((p) => p.id === projectId);
  const dlg = document.getElementById("dlg-proj-settings") as HTMLDialogElement | null;
  const titleEl = document.getElementById("dlg-proj-settings-title");
  const bodyEl = document.getElementById("dlg-proj-settings-body");
  if (!proj || !dlg || !titleEl || !bodyEl) return;

  const f = proj.filters;
  const sh: ShieldPolicy = f.shield || {
    enabled: true,
    mode: "detect",
    quarantine_threshold: 80,
    quarantine_ttl_sec: 900,
    enforce_origin_check: false,
    secret_leak_alerts: true,
    log_ids_enabled: true,
    canary_globals: ["__BF_INTERNAL_SECRETS__"]
  };
  titleEl.textContent = `Filters & Scrubbing — ${proj.name}`;
  bodyEl.innerHTML = `
    <form id="proj-settings-form" class="stack-col">
      <label for="pf-domains">Allowed Domains (one per line or comma-separated)
        <textarea id="pf-domains" name="allowed_domains" rows="2" placeholder="app.example.com">${esc((f.allowed_domains || []).join("\n"))}</textarea>
      </label>
      <label for="pf-ignore-msg">Ignored Error Patterns (one per line)
        <textarea id="pf-ignore-msg" name="ignore_messages" rows="2" placeholder="ResizeObserver loop">${esc((f.ignore_messages || []).join("\n"))}</textarea>
      </label>
      <label class="check-row" for="pf-ext">
        <input id="pf-ext" type="checkbox" name="ignore_browser_extensions" ${f.ignore_browser_extensions ? "checked" : ""}>
        <span>Ignore browser extension errors</span>
      </label>
      <label class="check-row" for="pf-third-party">
        <input id="pf-third-party" type="checkbox" name="ignore_third_party_scripts" ${f.ignore_third_party_scripts !== false ? "checked" : ""}>
        <span>Ignore third-party widget errors (Google Translate, external trackers)</span>
      </label>
      <label class="check-row" for="pf-crawl">
        <input id="pf-crawl" type="checkbox" name="ignore_crawlers" ${f.ignore_crawlers ? "checked" : ""}>
        <span>Ignore known bots / crawlers</span>
      </label>
      <label class="check-row" for="pf-local">
        <input id="pf-local" type="checkbox" name="ignore_localhost" ${f.ignore_localhost ? "checked" : ""}>
        <span>Ignore localhost events</span>
      </label>
      <label class="check-row" for="pf-ip">
        <input id="pf-ip" type="checkbox" name="scrub_ip_addresses" ${f.scrub_ip_addresses ? "checked" : ""}>
        <span>Scrub client IP addresses</span>
      </label>
      <label class="check-row" for="pf-emails">
        <input id="pf-emails" type="checkbox" name="scrub_emails" ${f.scrub_emails ? "checked" : ""}>
        <span>Scrub email addresses from payloads</span>
      </label>
      <label class="check-row" for="pf-agg-keys">
        <input id="pf-agg-keys" type="checkbox" name="aggressive_key_match" ${f.aggressive_key_match ? "checked" : ""}>
        <span>Aggressive Sensitive Key Substring Scrubbing (custom_auth_token, user_secret...)</span>
      </label>
      <label for="pf-throttle">Project Event Throttle Rate (% dropped, 0-100)
        <input id="pf-throttle" name="event_throttle_rate" type="number" min="0" max="100" value="${f.event_throttle_rate ?? 0}">
      </label>
      <label for="pf-storm-thresh">Storm Sample Threshold (events/min)
        <input id="pf-storm-thresh" name="storm_sample_threshold" type="number" min="0" value="${f.storm_sample_threshold}">
      </label>
      <label for="pf-storm-every">Storm Sample 1 in N
        <input id="pf-storm-every" name="storm_sample_every" type="number" min="1" value="${f.storm_sample_every}">
      </label>
      <label for="pf-promote">Auto-Promote Log Level to Issue
        <select id="pf-promote" name="auto_promote_log_level">
          <option value="" ${!f.auto_promote_log_level ? "selected" : ""}>Disabled</option>
          <option value="error" ${f.auto_promote_log_level === "error" ? "selected" : ""}>error</option>
          <option value="fatal" ${f.auto_promote_log_level === "fatal" ? "selected" : ""}>fatal</option>
        </select>
      </label>
      <label for="pf-safe-keys">Safe Keys Allowlist (comma-separated, never scrubbed)
        <input id="pf-safe-keys" name="safe_keys" type="text" autocomplete="off" value="${esc((f.safe_keys || []).join(", "))}">
      </label>
      <label for="pf-sens-keys">Extra Sensitive Keys (comma-separated)
        <input id="pf-sens-keys" name="sensitive_keys" type="text" autocomplete="off" value="${esc((f.sensitive_keys || []).join(", "))}">
      </label>
      <h3>Anti-REA Security Shield &amp; Mini-IDS</h3>
      <label class="check-row" for="pf-sh-en">
        <input id="pf-sh-en" type="checkbox" name="shield_enabled" ${sh.enabled ? "checked" : ""}>
        <span>Enable Anti-REA Shield &amp; Mini-IDS</span>
      </label>
      <label for="pf-sh-mode">Protection Mode
        <select id="pf-sh-mode" name="shield_mode">
          <option value="detect" ${sh.mode === "detect" ? "selected" : ""}>detect (Telemetry &amp; Alerts only)</option>
          <option value="defend" ${sh.mode === "defend" ? "selected" : ""}>defend (Clear ephemeral tokens on threat)</option>
          <option value="lockdown" ${sh.mode === "lockdown" ? "selected" : ""}>lockdown (Lock client runtime + quarantine)</option>
        </select>
      </label>
      <label for="pf-sh-thresh">Quarantine Risk Score Threshold (10-100)
        <input id="pf-sh-thresh" name="shield_threshold" type="number" min="10" max="100" value="${sh.quarantine_threshold}">
      </label>
      <label for="pf-sh-ttl">Quarantine TTL (seconds)
        <input id="pf-sh-ttl" name="shield_ttl" type="number" min="60" max="86400" value="${sh.quarantine_ttl_sec}">
      </label>
      <label class="check-row" for="pf-sh-orig">
        <input id="pf-sh-orig" type="checkbox" name="shield_enforce_origin" ${sh.enforce_origin_check ? "checked" : ""}>
        <span>Enforce Allowed Domains Origin check on Shield ingest</span>
      </label>
      <label class="check-row" for="pf-sh-leaks">
        <input id="pf-sh-leaks" type="checkbox" name="shield_secret_leaks" ${sh.secret_leak_alerts ? "checked" : ""}>
        <span>Secret Leak Radar (alert when live keys/JWTs are scrubbed)</span>
      </label>
      <label class="check-row" for="pf-sh-ids">
        <input id="pf-sh-ids" type="checkbox" name="shield_log_ids" ${sh.log_ids_enabled ? "checked" : ""}>
        <span>Log-Driven Mini-IDS (SQLi/Traversal/403 bursts)</span>
      </label>
      <label for="pf-sh-canaries">Canary Globals (comma-separated trap properties)
        <input id="pf-sh-canaries" name="shield_canaries" type="text" autocomplete="off" value="${esc((sh.canary_globals || []).join(", "))}">
      </label>
      <button type="submit" autofocus>Save Filters &amp; Scrubbing</button>
    </form>`;

  const form = document.getElementById("proj-settings-form") as HTMLFormElement | null;
  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const getChecked = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.checked ?? false;
    const getVal = (id: string) =>
      (document.getElementById(id) as HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null)?.value || "";

    const payload: ProjectFilters = {
      allowed_domains: splitFilterList(getVal("pf-domains")),
      ignore_messages: splitFilterList(getVal("pf-ignore-msg")),
      ignore_browser_extensions: getChecked("pf-ext"),
      ignore_third_party_scripts: getChecked("pf-third-party"),
      ignore_crawlers: getChecked("pf-crawl"),
      ignore_localhost: getChecked("pf-local"),
      scrub_ip_addresses: getChecked("pf-ip"),
      scrub_emails: getChecked("pf-emails"),
      storm_sample_threshold: Math.max(0, Number(getVal("pf-storm-thresh") || 0)),
      storm_sample_every: Math.max(1, Number(getVal("pf-storm-every") || 1)),
      event_throttle_rate: Math.min(100, Math.max(0, Number(getVal("pf-throttle") || 0))),
      auto_promote_log_level: getVal("pf-promote") || null,
      aggressive_key_match: getChecked("pf-agg-keys"),
      safe_keys: splitFilterList(getVal("pf-safe-keys")),
      sensitive_keys: splitFilterList(getVal("pf-sens-keys")),
      shield: {
        enabled: getChecked("pf-sh-en"),
        mode: getVal("pf-sh-mode") || "detect",
        quarantine_threshold: Math.min(100, Math.max(10, Number(getVal("pf-sh-thresh") || 80))),
        quarantine_ttl_sec: Math.min(86400, Math.max(60, Number(getVal("pf-sh-ttl") || 900))),
        enforce_origin_check: getChecked("pf-sh-orig"),
        secret_leak_alerts: getChecked("pf-sh-leaks"),
        log_ids_enabled: getChecked("pf-sh-ids"),
        canary_globals: splitFilterList(getVal("pf-sh-canaries"))
      }
    };

    const res = await apiFetch<Project>(
      `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/settings/`,
      { method: "PUT", body: payload }
    );
    if (!res.ok || !res.data) {
      showToast(res.error || "Failed saving project filters");
      return;
    }
    const idx = state.projects.findIndex((p) => p.id === proj.id);
    if (idx >= 0) state.projects[idx] = res.data;
    dlg.close();
    renderMainPane();
    showToast("Project filters saved");
  });

  openDialog(dlg);
}

function renderProjectKeysDialogBody(proj: Project): void {
  const bodyEl = document.getElementById("dlg-proj-keys-body");
  if (!bodyEl) return;
  const origin = publicOrigin();

  const keyRows = state.activeProjectKeys.length
    ? state.activeProjectKeys
        .map((k) => {
          const dsn = `${origin.replace("://", `://${k.public_key}@`)}/${proj.id}`;
          return `
          <tr>
            <th scope="row">${esc(k.label)}</th>
            <td data-label="Public Key" class="mono">${esc(k.public_key)}</td>
            <td data-label="Rate Limit (min)">
              <input type="number" class="compact-input" min="1" max="100000" aria-label="Rate limit for ${esc(k.label)}" data-key-rate="${k.id}" value="${k.rate_limit_per_min}">
            </td>
            <td data-label="Active">
              <input type="checkbox" aria-label="Active state for ${esc(k.label)}" data-key-active="${k.id}" ${k.is_active ? "checked" : ""}>
            </td>
            <td data-label="Actions">
              <div class="row-gap">
                <button type="button" data-save-proj-key="${k.id}">Save</button>
                <button type="button" data-copy-text="${esc(dsn)}">Copy DSN</button>
                <button type="button" class="btn-danger" data-del-proj-key="${k.id}">Revoke</button>
              </div>
            </td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="5">No active DSN keys for this project.</td></tr>`;

  bodyEl.innerHTML = `
    <div class="stack-col">
      <form id="proj-key-create-form" class="row-gap">
        <label for="new-proj-key-label">New Key Label
          <input id="new-proj-key-label" name="label" type="text" required autocomplete="off" placeholder="Staging Browser" autofocus>
        </label>
        <button type="submit">Create DSN Key</button>
      </form>
      ${renderDataTable("pkeys-cap", "Project DSN Keys", ["Label", "Public Key", "Limit/min", "Active", "Actions"], keyRows)}
    </div>`;

  bodyEl.querySelectorAll<HTMLButtonElement>("[data-save-proj-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const keyId = Number(btn.dataset.saveProjKey);
      const rateEl = bodyEl.querySelector<HTMLInputElement>(`[data-key-rate="${keyId}"]`);
      const activeEl = bodyEl.querySelector<HTMLInputElement>(`[data-key-active="${keyId}"]`);
      const rate = Math.min(100000, Math.max(1, Number(rateEl?.value || 600)));
      const active = activeEl?.checked ?? true;
      const res = await apiFetch<ProjectKeyItem>(
        `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/keys/${keyId}/`,
        { method: "PUT", body: { rate_limit_per_min: rate, is_active: active } }
      );
      showToast(res.ok ? "DSN key updated" : res.error || "Failed updating DSN key");
      await refreshProjectKeysAndProjects(proj);
    });
  });

  const form = document.getElementById("proj-key-create-form") as HTMLFormElement | null;
  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const label = (document.getElementById("new-proj-key-label") as HTMLInputElement | null)?.value?.trim() || "";
    const res = await apiFetch<ProjectKeyItem>(
      `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/keys/`,
      { method: "POST", body: { label } }
    );
    if (!res.ok) {
      showToast(res.error || "Failed creating DSN key");
      return;
    }
    showToast("DSN key created");
    await refreshProjectKeysAndProjects(proj);
  });

  bodyEl.querySelectorAll<HTMLButtonElement>("[data-del-proj-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const keyId = Number(btn.dataset.delProjKey);
      const res = await apiFetch(
        `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/keys/${keyId}/`,
        { method: "DELETE" }
      );
      if (!res.ok) {
        showToast(res.error || "Failed revoking DSN key");
        return;
      }
      showToast("DSN key revoked");
      await refreshProjectKeysAndProjects(proj);
    });
  });
}

async function refreshProjectKeysAndProjects(proj: Project): Promise<void> {
  const [keysRes, projRes] = await Promise.all([
    apiFetch<ProjectKeyItem[]>(
      `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/keys/`
    ),
    apiFetch<Project[]>(`/api/0/organizations/${encodeURIComponent(state.orgSlug)}/projects/`)
  ]);
  if (keysRes.ok && keysRes.data) state.activeProjectKeys = keysRes.data;
  if (projRes.ok && projRes.data) state.projects = projRes.data;
  const freshProj = state.projects.find((p) => p.id === proj.id) || proj;
  renderProjectKeysDialogBody(freshProj);
  if (state.tab === "projects") renderMainPane();
}

async function openProjectKeysDialog(projectId: number): Promise<void> {
  const proj = state.projects.find((p) => p.id === projectId);
  const dlg = document.getElementById("dlg-proj-keys") as HTMLDialogElement | null;
  const titleEl = document.getElementById("dlg-proj-keys-title");
  if (!proj || !dlg || !titleEl) return;

  titleEl.textContent = `DSN Keys — ${proj.name}`;
  const res = await apiFetch<ProjectKeyItem[]>(
    `/api/0/projects/${encodeURIComponent(state.orgSlug)}/${encodeURIComponent(proj.slug)}/keys/`
  );
  if (!res.ok || !res.data) {
    showToast(res.error || "Failed loading DSN keys");
    return;
  }
  state.activeProjectKeys = res.data;
  renderProjectKeysDialogBody(proj);
  openDialog(dlg);
}

function roleDefaultScopes(role: string): string[] {
  if (role === "owner") return ALL_TOKEN_SCOPES;
  if (role === "manager") {
    return [
      "org:read",
      "org:write",
      "member:read",
      "member:write",
      "member:admin",
      "project:read",
      "project:write",
      "project:admin",
      "project:releases",
      "event:read",
      "event:write",
      "event:admin",
      "shield:read",
      "shield:write"
    ];
  }
  if (role === "admin") {
    return [
      "org:read",
      "member:read",
      "project:read",
      "project:write",
      "project:admin",
      "project:releases",
      "event:read",
      "event:write",
      "event:admin",
      "shield:read",
      "shield:write"
    ];
  }
  if (role === "member") {
    return [
      "org:read",
      "member:read",
      "project:read",
      "project:releases",
      "event:read",
      "event:write",
      "event:admin",
      "shield:read"
    ];
  }
  return ["org:read", "project:read", "event:read", "shield:read"];
}

function openCreateDialog(kind: "project" | "monitor" | "alert" | "member" | "invite" | "token"): void {
  const dlg = document.getElementById("dlg-create") as HTMLDialogElement | null;
  const title = document.getElementById("dlg-create-title");
  const body = document.getElementById("dlg-create-body");
  if (!dlg || !title || !body) return;
  const projOptions = state.projects
    .map((p) => `<option value="${p.id}">${esc(p.name)}</option>`)
    .join("");

  if (kind === "project") {
    title.textContent = "Create Project";
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-proj-name">Project Name
          <input id="cr-proj-name" name="name" type="text" required autocomplete="off" placeholder="Acme Web" autofocus>
        </label>
        <label for="cr-proj-plat">Platform
          <select id="cr-proj-plat" name="platform">
            <option value="javascript">JavaScript / Browser</option>
            <option value="node">Node.js</option>
            <option value="php">PHP / Laravel</option>
            <option value="python">Python</option>
            <option value="rust">Rust</option>
          </select>
        </label>
        <button type="submit">Create Project</button>
      </form>`;
  } else if (kind === "monitor") {
    title.textContent = "New Heartbeat Monitor";
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-mon-proj">Project
          <select id="cr-mon-proj" name="project_id">${projOptions}</select>
        </label>
        <label for="cr-mon-name">Monitor Name
          <input id="cr-mon-name" name="name" type="text" required autocomplete="off" placeholder="Nightly Backup Cron" autofocus>
        </label>
        <label for="cr-mon-int">Expected Interval (sec)
          <input id="cr-mon-int" name="expected_interval_sec" type="number" value="60" min="10">
        </label>
        <button type="submit">Create Monitor</button>
      </form>`;
  } else if (kind === "member") {
    title.textContent = "Add Team Member";
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-mem-email">Email
          <input id="cr-mem-email" name="email" type="email" required autocomplete="email" spellcheck="false" placeholder="dev@company.com" autofocus>
        </label>
        <label for="cr-mem-name">Name
          <input id="cr-mem-name" name="name" type="text" required autocomplete="name" placeholder="Developer Name">
        </label>
        <label for="cr-mem-pw">Temporary Password (min 10 chars)
          <input id="cr-mem-pw" name="password" type="password" required minlength="10" autocomplete="new-password">
        </label>
        <label for="cr-mem-role">Role
          <select id="cr-mem-role" name="role">
            <option value="member" selected>member</option>
            <option value="admin">admin</option>
            <option value="manager">manager</option>
            <option value="viewer">viewer</option>
            <option value="owner">owner</option>
          </select>
        </label>
        <button type="submit">Add Member</button>
      </form>`;
  } else if (kind === "invite") {
    title.textContent = "Generate Expiring Invite Link (72h)";
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-inv-email">Invitee Email
          <input id="cr-inv-email" name="email" type="email" required autocomplete="email" spellcheck="false" placeholder="new.dev@company.com" autofocus>
        </label>
        <label for="cr-inv-role">Permission (Role)
          <select id="cr-inv-role" name="role">
            <option value="member" selected>member</option>
            <option value="admin">admin</option>
            <option value="manager">manager</option>
            <option value="viewer">viewer</option>
            <option value="owner">owner</option>
          </select>
        </label>
        <button type="submit">Generate 72h Link</button>
      </form>`;
  } else if (kind === "token") {
    title.textContent = "Generate Scoped & Expiring API Token";
    const defScopes = roleDefaultScopes("member");
    const scopeCheckboxes = ALL_TOKEN_SCOPES.map(
      (sc) => `
      <label class="check-row" for="tok-sc-${sc}">
        <input id="tok-sc-${sc}" type="checkbox" name="tok_scope" value="${sc}" ${defScopes.includes(sc) ? "checked" : ""}>
        <span class="mono">${sc}</span>
      </label>`
    ).join("");
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-tok-name">Token Name
          <input id="cr-tok-name" name="name" type="text" required autocomplete="off" placeholder="CI SourceMaps / MCP Read" value="CI Token" autofocus>
        </label>
        <label for="cr-tok-role">Access Level (Role)
          <select id="cr-tok-role" name="role">
            <option value="member" selected>member</option>
            <option value="viewer">viewer</option>
            <option value="admin">admin</option>
            <option value="manager">manager</option>
            <option value="owner">owner</option>
          </select>
        </label>
        <label for="cr-tok-exp">Expiration
          <select id="cr-tok-exp" name="expires_in_days">
            <option value="30">30 days</option>
            <option value="90" selected>90 days</option>
            <option value="365">365 days</option>
            <option value="0">No expiration</option>
          </select>
        </label>
        <div class="stack-col">
          <strong>Allowed Scopes</strong>
          <div class="scope-grid">${scopeCheckboxes}</div>
        </div>
        <button type="submit">Generate API Token</button>
      </form>`;
    const tokRoleSel = document.getElementById("cr-tok-role") as HTMLSelectElement | null;
    tokRoleSel?.addEventListener("change", () => {
      const allowed = roleDefaultScopes(tokRoleSel.value);
      body.querySelectorAll<HTMLInputElement>('input[name="tok_scope"]').forEach((cb) => {
        cb.checked = allowed.includes(cb.value);
      });
    });
  } else {
    title.textContent = "New Alert Rule";
    body.innerHTML = `
      <form id="create-res-form" class="stack-col">
        <label for="cr-al-proj">Project
          <select id="cr-al-proj" name="project_id">${projOptions}</select>
        </label>
        <label for="cr-al-name">Rule Name
          <input id="cr-al-name" name="name" type="text" required autocomplete="off" placeholder="Notify on error" autofocus>
        </label>
        <label for="cr-al-trigger">Trigger
          <select id="cr-al-trigger" name="trigger_type">
            <option value="new_issue">New Issue</option>
            <option value="regression">Regression</option>
            <option value="threshold">Event Threshold</option>
            <option value="fatal_log">Fatal Log</option>
            <option value="uptime_down">Uptime Down</option>
            <option value="security_threat">Security Threat (Anti-REA / Mini-IDS)</option>
            <option value="secret_leak">Secret Leak Detected (Radar)</option>
          </select>
        </label>
        <div id="cr-al-thresh-wrap" class="stack-col is-hidden">
          <label for="cr-al-thresh-cnt">Threshold Event Count
            <input id="cr-al-thresh-cnt" name="threshold_count" type="number" min="1" value="5">
          </label>
          <label for="cr-al-window">Window (sec)
            <input id="cr-al-window" name="window_sec" type="number" min="10" max="86400" value="60">
          </label>
        </div>
        <label for="cr-al-channel">Channel
          <select id="cr-al-channel" name="channel_type">
            <option value="webhook">Webhook (JSON + HMAC)</option>
            <option value="slack">Slack Webhook</option>
            <option value="discord">Discord Webhook (Rich Embeds)</option>
            <option value="telegram">Telegram Bot (Chat ID + Bot Token)</option>
            <option value="email">Email (SMTP)</option>
          </select>
        </label>
        <div id="cr-al-webhook-wrap" class="stack-col">
          <label for="cr-al-url">HTTPS Target URL
            <input id="cr-al-url" name="target_url" type="url" required placeholder="https://hooks.slack.com/services/...">
          </label>
          <label for="cr-al-secret">Webhook HMAC Secret (optional)
            <input id="cr-al-secret" name="webhook_secret" type="password" autocomplete="new-password" placeholder="Optional X-BugFinder-Signature secret">
          </label>
        </div>
        <div id="cr-al-telegram-wrap" class="stack-col is-hidden">
          <label for="cr-al-tg-chat">Telegram Chat ID or @channel
            <input id="cr-al-tg-chat" name="tg_chat_id" type="text" autocomplete="off" spellcheck="false" pattern="^(@[A-Za-z][A-Za-z0-9_]{4,31}|-?[0-9]{5,20})$" placeholder="-1001234567890 or @ops_alerts">
          </label>
          <label for="cr-al-tg-token">Bot Token (encrypted at rest)
            <input id="cr-al-tg-token" name="tg_bot_token" type="password" autocomplete="new-password" placeholder="123456789:AAH... (from @BotFather)">
          </label>
        </div>
        <div id="cr-al-email-wrap" class="stack-col is-hidden">
          <label for="cr-al-email">Email Recipient
            <input id="cr-al-email" name="email_to" type="email" autocomplete="email" spellcheck="false" placeholder="oncall@company.com">
          </label>
        </div>
        <button type="submit">Save Alert Rule</button>
      </form>`;

    const trigSel = document.getElementById("cr-al-trigger") as HTMLSelectElement | null;
    const threshWrap = document.getElementById("cr-al-thresh-wrap");
    const syncThresh = () => {
      threshWrap?.classList.toggle("is-hidden", trigSel?.value !== "threshold");
    };
    trigSel?.addEventListener("change", syncThresh);
    syncThresh();

    const chSel = document.getElementById("cr-al-channel") as HTMLSelectElement | null;
    const webWrap = document.getElementById("cr-al-webhook-wrap");
    const tgWrap = document.getElementById("cr-al-telegram-wrap");
    const emailWrap = document.getElementById("cr-al-email-wrap");
    const urlInput = document.getElementById("cr-al-url") as HTMLInputElement | null;
    const tgChatInput = document.getElementById("cr-al-tg-chat") as HTMLInputElement | null;
    const tgTokenInput = document.getElementById("cr-al-tg-token") as HTMLInputElement | null;
    const emailInput = document.getElementById("cr-al-email") as HTMLInputElement | null;
    const syncChannel = () => {
      const ch = chSel?.value || "webhook";
      const isEmail = ch === "email";
      const isTg = ch === "telegram";
      const isWeb = !isEmail && !isTg;
      webWrap?.classList.toggle("is-hidden", !isWeb);
      tgWrap?.classList.toggle("is-hidden", !isTg);
      emailWrap?.classList.toggle("is-hidden", !isEmail);
      if (urlInput) {
        urlInput.required = isWeb;
        urlInput.placeholder =
          ch === "discord"
            ? "https://discord.com/api/webhooks/..."
            : "https://hooks.slack.com/services/...";
      }
      if (tgChatInput) tgChatInput.required = isTg;
      if (tgTokenInput) tgTokenInput.required = isTg;
      if (emailInput) emailInput.required = isEmail;
    };
    chSel?.addEventListener("change", syncChannel);
    syncChannel();
  }

  const form = document.getElementById("create-res-form") as HTMLFormElement | null;
  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = Object.fromEntries(new FormData(form).entries()) as Record<string, any>;
    if (raw.project_id) raw.project_id = Number(raw.project_id);
    if (raw.expected_interval_sec) raw.expected_interval_sec = Number(raw.expected_interval_sec);
    if (raw.threshold_count) raw.threshold_count = Number(raw.threshold_count);
    if (raw.window_sec) raw.window_sec = Number(raw.window_sec);
    if (kind === "alert") {
      if (raw.channel_type === "telegram") {
        raw.target_url = String(raw.tg_chat_id || "").trim();
        raw.webhook_secret = String(raw.tg_bot_token || "").trim();
        delete raw.email_to;
      } else if (raw.channel_type === "email") {
        delete raw.target_url;
        delete raw.webhook_secret;
      } else {
        delete raw.email_to;
      }
      delete raw.tg_chat_id;
      delete raw.tg_bot_token;
    }
    if (kind === "token") {
      const checkedScopes = Array.from(
        form.querySelectorAll<HTMLInputElement>('input[name="tok_scope"]:checked')
      ).map((el) => el.value);
      const expDays = Number(raw.expires_in_days || 0);
      delete raw.tok_scope;
      raw.scopes = checkedScopes;
      raw.expires_in_days = expDays > 0 ? expDays : null;
    }

    const url =
      kind === "project"
        ? `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/projects/`
        : kind === "monitor"
        ? `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/monitors/`
        : kind === "member"
        ? `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/members/`
        : kind === "invite"
        ? `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/invitations/`
        : kind === "token"
        ? `/api/0/api-tokens/`
        : `/api/0/organizations/${encodeURIComponent(state.orgSlug)}/alerts/`;

    const submitCreate = async () => {
      const res = await apiFetch<any>(url, { method: "POST", body: raw });
      if (res.reauth_required) {
        dlg.close();
        openReauthDialog(submitCreate, res.code === "mfa_step_up_required");
        return;
      }
      if (!res.ok) {
        showToast(res.error || "Failed creating item");
        return;
      }
      if (kind === "token" && res.data?.token) {
        state.lastCreatedToken = res.data.token;
      }
      if (kind === "invite" && res.data?.invite_url) {
        state.lastInviteUrl = `${publicOrigin()}${res.data.invite_url}`;
      }
      dlg.close();
      await loadCurrentTabData();
      renderMainPane();
      showToast(
        kind === "project"
          ? "Project created"
          : kind === "monitor"
          ? "Monitor created"
          : kind === "member"
          ? "Member added"
          : kind === "invite"
          ? "72h invite link generated"
          : kind === "token"
          ? "Scoped API token generated"
          : "Alert rule saved"
      );
    };
    await submitCreate();
  });

  openDialog(dlg);
}

window.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && state.user) {
    e.preventDefault();
    const dlg = document.getElementById("dlg-cmdk") as HTMLDialogElement | null;
    if (dlg && !dlg.open) openDialog(dlg);
  }
});

window.addEventListener("pagehide", () => {
  stopLiveTail();
  stopConnectSse();
});

boot();
