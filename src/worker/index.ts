import QRCode from 'qrcode';
import { findBank, VIETQR_BANKS } from '../shared/banks';
import { BANK_APP_DEEPLINKS } from '../shared/deeplinks';
import { bytesToBase64, sanitizeHalftonePreset } from '../shared/halftone';
import type {
  AdminAuthMethod,
  AdminPasswordSource,
  AiProviderMode,
  AiTestMode,
  CatalogFieldMapping,
  EdgeCapabilities,
  OrderLineItem,
  ParsedTransactionResult,
  PublicLegalInfo,
  QrStudioTemplate,
  SystemDiagnosticsSnapshot,
  TransactionRecord,
  UniversalParserConfig,
  UniversalParserRule,
  UniversalParserRuleVersion,
  UniversalParserSample,
} from '../shared/types';
import {
  filterConfigForOwner,
  MAX_PREVIOUS_RULE_VERSIONS,
  parseUniversalParserConfigJson,
  runUniversalParserEngine,
  sanitizeOwnerId,
  sanitizeSourceName,
  sanitizeUniversalParserRuleInput,
  UNIVERSAL_PARSER_PRESETS,
  universalToLegacyParsed,
} from '../shared/universal-parser';
import { inspectCatalogPayload } from '../shared/catalog';
import { fetchRemoteCatalogPayload, loadMergedCatalog, readResponseBytesBounded } from './catalog-fetcher';
import { renderVietQrPng } from './qr-png';
import { generateVietQRPayload, normalizeAccountNumber } from '../shared/vietqr';
import {
  buildParserAiStatus,
  classifyWithWorkersAi,
  generateRegexRuleWithWorkersAi,
  isAiRuntimeAvailable,
  shouldInvokeAiFallback,
} from './ai-classifier';
import {
  fetchOpenAiCompatibleModels,
  maskSecretPreview,
  resolveOpenAiEndpoints,
  resolveOriginBoundSecret,
  resolveSubmittedAiApiKey,
} from './openai-compat';
import {
  generateRandomSecret,
  sha256Hex,
  signAdminSession,
  timingSafeEqualStr,
  verifyAdminSessionDecoded,
  verifyWebhookSignature,
} from './crypto';
import {
  cancelPaymentLink,
  checkLoginRateLimit,
  clearLoginFailures,
  consumeActionRateLimit,
  createAdminSessionRecord,
  createManualMcpOauthClient,
  createPaymentLink,
  createWebhook,
  deleteMcpOauthClient,
  ensureSchema,
  expireDuePaymentLinks,
  exportTransactionsCsv,
  getDashboardSummary,
  getInboundEvent,
  getPublicPaymentLinkBySlug,
  getSettings,
  getTransactionDetail,
  getUniversalParserConfig,
  getWebhookById,
  invalidateBankAccountsCache,
  isFtsAvailable,
  listActiveAdminSessions,
  listBankAccounts,
  listDeliveries,
  listInboundEvents,
  listMcpOauthClients,
  listMcpOauthSessions,
  listPaymentLinks,
  listSepayApiTransactions,
  listStaffCreditTransactions,
  listTransactions,
  listWebhooks,
  mapDeliveryRow,
  mapTransactionRow,
  markGeneratedAdminPasswordClaimed,
  pruneExpiredAuthArtifacts,
  recordLoginFailure,
  redactSettingsForClient,
  resolveAllowedAdminEmails,
  resolveGoogleClientId,
  resolveRuntimeSecrets,
  revokeAdminSessionByIdWithInfo,
  revokeAdminSessionBySessionId,
  revokeGoogleAdminSessions,
  revokeMcpOauthSession,
  revokeOtherAdminSessions,
  saveUniversalParserConfig,
  touchAdminSession,
  TransactionValidationError,
  TX_SUMMARY_COLUMNS,
  updateCustomAdminPassword,
  updateSettings,
  updateTransaction,
  updateWebhook,
  validateTrackedAdminSessionWithTouch,
  verifyAdminPasswordInput,
  type RuntimeSecrets,
} from './db';
import {
  assertAllowedWebhookUrl,
  dispatchWebhooksForTransaction,
  executeDeliveryById,
  formatVietnamSqlDateTime,
  normalizeWebhookMethod,
  recomputeTransactionWebhookStatus,
  retryDueDeliveries,
  retryTransactionDeliveries,
  sendTelegramTransactionAlert,
  sendTestWebhook,
} from './dispatcher';
import { parseStoredMail } from '../shared/mail';
import type { Env } from './env';
import { createPayosPaymentLink, ingestPayosWebhook } from './payos';
import {
  extractOrderId,
  htmlToCleanText,
  parseBankEmail,
  parseBankNotification,
  splitNotificationBatch,
} from './parser';
import {
  evaluateNotificationPipeline,
  ingestJsonEmail,
  ingestRawMimeEmail,
  ingestUniversalPayload,
  ingestWebhookJson,
  parseMacroDroidTextEnvelope,
  parseWebhookPayload,
  resolveMergedOrderPrefixes,
  tryUniversalRulesOverride,
  unwrapNestedNotificationJson,
} from './pipeline';
import { verifyCloudflareAccessJwt, verifyGoogleIdToken, verifyTurnstileToken } from './security';
import { autoBindCloudflareEmailDomain } from './email-routing';
import { buildOpenApiSpec, handleGptActionRequest, handleMcpRequest } from './mcp';
import { getMcpWidgetHtml, MCP_WIDGET_URIS } from '../shared/mcp-widgets';
import { handleOauthRequest, validateOauthClientRedirectUri } from './oauth';
import {
  broadcastRealtimePaymentLink,
  broadcastRealtimeTransactionUpdate,
  revokeAdminRealtimeSockets,
  revokeStaffRealtimeSockets,
  scheduleRealtimeWakeup,
  syncRealtimeAlarmFromDb,
} from './realtime';
import { synthesizeVietnameseSpeech } from './tts';
import {
  deleteAllOtherAdminPushSubscriptions,
  deletePushSubscriptionsForSessions,
  deleteStaffPushSubscriptions,
  getOrCreateVapidKeys,
  removePushSubscriptionByEndpoint,
  sendTestWebPush,
  upsertPushSubscription,
  validatePushSubscriptionInput,
} from './web-push';
import { matchesImageMagicBytes, scanMenuImageWithVision, verifyTransferReceiptImage, VisionInputError } from './vision';
import { APP_VERSION, normalizeUpstreamRepo } from '../shared/version';
import { checkSystemVersion } from './updater';
import { isTxVisibleToKey, matchesIfNoneMatch } from '../shared/open-api';
import {
  authenticateOpenApiKey,
  createOpenApiKeyAdmin,
  deleteOpenApiKeyAdmin,
  extractOpenApiToken,
  handleOpenApiV1Request,
  listOpenApiKeysAdmin,
  sendOpenApiTestEventAdmin,
  updateOpenApiKeyAdmin,
  type CachedApiKey,
} from './open-api';

export { RealtimeHub } from './realtime';

const SESSION_COOKIE = 'pp_session';
const MAX_JSON_BYTES = 256 * 1024;
const MAX_EMAIL_BYTES = 2 * 1024 * 1024;

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://accounts.google.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://cdn.vietqr.io https://img.vietqr.io https://vietqr.net https://lh3.googleusercontent.com; media-src 'self' blob: data:; connect-src 'self' ws: wss: https://challenges.cloudflare.com https://fonts.googleapis.com https://fonts.gstatic.com https://accounts.google.com; frame-src 'self' https://challenges.cloudflare.com https://accounts.google.com; frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'; base-uri 'self'; form-action 'self'",
};

class HttpError extends Error {
  status: number;
  extraHeaders?: Record<string, string>;
  constructor(status: number, message: string, extraHeaders?: Record<string, string>) {
    super(message);
    this.status = status;
    this.extraHeaders = extraHeaders;
  }
}

function withSecurityHeaders(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function json(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readBoundedBuffer(request: Request, maxBytes: number): Promise<ArrayBuffer> {
  const declared = Number(request.headers.get('content-length') || 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new HttpError(413, 'Kích thước dữ liệu gửi lên vượt quá giới hạn cho phép');
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    throw new HttpError(413, 'Kích thước dữ liệu gửi lên vượt quá giới hạn cho phép');
  }
  return buf;
}

async function readBoundedText(request: Request, maxBytes = MAX_JSON_BYTES): Promise<string> {
  const buf = await readBoundedBuffer(request, maxBytes);
  return new TextDecoder().decode(buf);
}

async function readJsonBody<T = Record<string, unknown>>(
  request: Request,
  maxBytes = MAX_JSON_BYTES,
): Promise<T> {
  const raw = await readBoundedText(request, maxBytes);
  if (!raw.trim()) return {} as T;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'Dữ liệu JSON phải là một đối tượng hợp lệ');
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'Dữ liệu JSON gửi lên không hợp lệ');
  }
}

function isSameOriginMutation(request: Request, expectedOrigin: string): boolean {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  const origin = request.headers.get('origin');
  if (origin && origin !== expectedOrigin) return false;
  const fetchSite = request.headers.get('sec-fetch-site')?.toLowerCase();
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  if (!origin) {
    const referer = request.headers.get('referer');
    if (referer) {
      try {
        if (new URL(referer).origin !== expectedOrigin) return false;
      } catch {
        return false;
      }
    }
  }
  return true;
}

function safeDecodePathSegment(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function getClientIp(request: Request): string {
  return request.headers.get('cf-connecting-ip')?.trim() || 'local';
}

function getEdgeCache(): Cache | undefined {
  return typeof caches !== 'undefined' ? (caches as unknown as { default?: Cache }).default : undefined;
}

async function storeInEdgeCache(
  edgeCache: Cache | undefined,
  cacheKey: Request | undefined,
  body: ArrayBuffer | string,
  contentType: string,
  ttlSec: number,
  ctx?: ExecutionContext,
): Promise<void> {
  if (!edgeCache || !cacheKey) return;
  const cacheCopy = new Response(body, {
    status: 200,
    headers: {
      'Content-Type': contentType,
      'Cache-Control': `public, max-age=${ttlSec}`,
    },
  });
  if (ctx) ctx.waitUntil(edgeCache.put(cacheKey, cacheCopy));
  else await edgeCache.put(cacheKey, cacheCopy);
}

function buildEdgeCacheHitResponse(
  cached: Response,
  opts: { cacheControl: string; etag: string; crossOrigin?: boolean },
): Response {
  const headers = new Headers(cached.headers);
  headers.set('Cache-Control', opts.cacheControl);
  headers.set('ETag', opts.etag);
  headers.set('X-Edge-Cache', 'HIT');
  if (opts.crossOrigin) headers.set('Cross-Origin-Resource-Policy', 'cross-origin');
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(cached.body, {
    status: cached.status,
    statusText: cached.statusText,
    headers,
  });
}

async function enforceTokenRateLimit(db: D1Database, request: Request): Promise<void> {
  const rate = await checkLoginRateLimit(db, `tok:${getClientIp(request)}`);
  if (!rate.allowed) {
    throw new HttpError(
      429,
      `Quá nhiều yêu cầu sai khoá xác thực. Vui lòng thử lại sau ${rate.retryAfterSec} giây.`,
      { 'Retry-After': String(rate.retryAfterSec) },
    );
  }
}

async function recordTokenFailure(db: D1Database, request: Request): Promise<void> {
  await recordLoginFailure(db, `tok:${getClientIp(request)}`);
}

async function resolveQrAccountForRequest(
  request: Request,
  env: Env,
  bankParam: string,
  accParam: string,
  allowDefaultFallback: boolean,
  waitUntil?: (p: Promise<unknown>) => void,
): Promise<
  | {
      ok: true;
      bank: NonNullable<ReturnType<typeof findBank>>;
      accountNumber: string;
      accountHolder: string;
      isAdmin: boolean;
      isOwnedAccount: boolean;
    }
  | { ok: false; response: Response }
> {
  const accounts = await listBankAccounts(env.DB);
  const isAdmin = await isAdminAuthenticated(request, env, undefined, waitUntil);

  let resolvedAccNumber = normalizeAccountNumber(accParam);
  let resolvedHolder = '';
  let bank = bankParam ? findBank(bankParam) : undefined;

  if (!resolvedAccNumber) {
    if (!allowDefaultFallback) {
      return { ok: false, response: json({ error: 'Thiếu hoặc sai tham số bank / acc hợp lệ' }, 400) };
    }
    const preferred =
      (bank
        ? accounts.find((a) => (findBank(a.bank_code)?.code || a.bank_code).toUpperCase() === bank!.code)
        : undefined) ||
      accounts.find((a) => a.is_default) ||
      accounts[0];
    if (!preferred) {
      return { ok: false, response: json({ error: 'Chưa cấu hình tài khoản ngân hàng nhận tiền trong shop' }, 400) };
    }
    resolvedAccNumber = normalizeAccountNumber(preferred.account_number);
    resolvedHolder = preferred.account_holder;
    bank = bank || findBank(preferred.bank_code);
  } else if (!bank) {
    if (!allowDefaultFallback) {
      return { ok: false, response: json({ error: 'Thiếu hoặc sai tham số bank / acc hợp lệ' }, 400) };
    }
    const matched = accounts.find((a) => normalizeAccountNumber(a.account_number) === resolvedAccNumber);
    if (matched) {
      bank = findBank(matched.bank_code);
      resolvedHolder = matched.account_holder;
    }
  } else {
    const matched = accounts.find(
      (a) =>
        normalizeAccountNumber(a.account_number) === resolvedAccNumber &&
        (findBank(a.bank_code)?.code || a.bank_code).toUpperCase() === bank!.code,
    );
    if (matched) {
      resolvedHolder = matched.account_holder;
    }
  }

  if (!bank || !/^[A-Za-z0-9]{4,24}$/.test(resolvedAccNumber)) {
    return { ok: false, response: json({ error: 'Thiếu hoặc sai tham số bank / acc hợp lệ' }, 400) };
  }

  // Enforce shop bank_accounts allowlist for public / unauthenticated requests
  const isOwnedShopAccount = accounts.some(
    (a) =>
      normalizeAccountNumber(a.account_number) === resolvedAccNumber &&
      (findBank(a.bank_code)?.code || a.bank_code).toUpperCase() === bank!.code,
  );
  if (!isAdmin && !isOwnedShopAccount) {
    return {
      ok: false,
      response: json({ error: 'Số tài khoản chưa được đăng ký trong cấu hình shop của bạn' }, 403),
    };
  }

  return {
    ok: true,
    bank,
    accountNumber: resolvedAccNumber,
    accountHolder: resolvedHolder,
    isAdmin,
    isOwnedAccount: isOwnedShopAccount,
  };
}
function readCookie(request: Request, name: string): string | null {
  const raw = request.headers.get('cookie');
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0 && part.slice(0, idx).trim() === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

const ADMIN_SESSION_TTL_SEC = 7 * 86400;

interface ResolvedAdminAuth {
  authenticated: boolean;
  accessEmail: string | null;
  authMethod: AdminAuthMethod | null;
  currentSessionId: string | null;
  passwordSource: AdminPasswordSource;
}

function buildSessionCookie(token: string, url: URL, maxAgeSeconds = ADMIN_SESSION_TTL_SEC): string {
  const isSecure = url.protocol === 'https:';
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${isSecure ? '; Secure' : ''}`;
}

async function issueTrackedAdminSession(params: {
  request: Request;
  env: Env;
  url: URL;
  sessionSecret: string;
  method: 'password' | 'google';
  email?: string | null;
}): Promise<{ jti: string; token: string; cookie: string }> {
  const jti = generateRandomSecret('adm_', 12);
  const email = params.email ? params.email.trim().toLowerCase() : null;
  const token = await signAdminSession(params.sessionSecret, ADMIN_SESSION_TTL_SEC, {
    jti,
    method: params.method,
    ...(email ? { email } : {}),
  });
  await createAdminSessionRecord(params.env.DB, {
    sessionId: jti,
    rawToken: token,
    authMethod: params.method,
    userEmail: email,
    ipAddress: getClientIp(params.request),
    userAgent: params.request.headers.get('user-agent') || null,
    ttlSeconds: ADMIN_SESSION_TTL_SEC,
  });
  return {
    jti,
    token,
    cookie: buildSessionCookie(token, params.url, ADMIN_SESSION_TTL_SEC),
  };
}

async function enforceTurnstileIfConfigured(
  env: Env,
  turnstileToken: unknown,
  clientIp: string,
  hostname: string,
): Promise<Response | null> {
  const turnstileSecret = env.TURNSTILE_SECRET_KEY?.trim();
  if (!turnstileSecret) return null;
  const check = await verifyTurnstileToken({
    token: String(turnstileToken || ''),
    remoteIp: clientIp,
    expectedHostname: hostname,
    secretKey: turnstileSecret,
  });
  if (!check.ok) {
    return json({ error: check.error || 'Xác minh Cloudflare Turnstile thất bại' }, 403);
  }
  return null;
}

async function resolveAdminAuth(
  request: Request,
  env: Env,
  secrets?: RuntimeSecrets,
  waitUntil?: (p: Promise<unknown>) => void,
): Promise<ResolvedAdminAuth> {
  const url = new URL(request.url);
  const resolved = secrets ?? (await resolveRuntimeSecrets(env.DB, env));
  const unauth: ResolvedAdminAuth = {
    authenticated: false,
    accessEmail: null,
    authMethod: null,
    currentSessionId: null,
    passwordSource: resolved.passwordSource,
  };

  if (env.CF_ACCESS_TEAM_DOMAIN?.trim() && env.CF_ACCESS_AUD?.trim()) {
    const access = await verifyCloudflareAccessJwt(request, env);
    if (access.ok) {
      if (!isSameOriginMutation(request, url.origin)) {
        return unauth;
      }
      if (resolved.adminPasswordGenerated && !resolved.adminPasswordClaimed) {
        const claimPromise = markGeneratedAdminPasswordClaimed(env.DB).catch(() => {});
        if (waitUntil) waitUntil(claimPromise);
        else await claimPromise;
      }
      return {
        authenticated: true,
        accessEmail: access.email || null,
        authMethod: 'cf_access',
        currentSessionId: null,
        passwordSource: resolved.passwordSource,
      };
    }
  }

  const secret = resolved.sessionSecret;
  if (!secret || !resolved.adminPassword) {
    return unauth;
  }

  const validateToken = async (token: string): Promise<ResolvedAdminAuth | null> => {
    const decoded = await verifyAdminSessionDecoded(token, secret);
    if (!decoded.valid) return null;
    if (decoded.jti) {
      const { active, needsTouch } = await validateTrackedAdminSessionWithTouch(env.DB, decoded.jti, token);
      if (!active) return null;
      if (needsTouch) {
        const touchPromise = touchAdminSession(env.DB, decoded.jti).catch(() => {});
        if (waitUntil) waitUntil(touchPromise);
        else await touchPromise;
      }
    }
    const authMethod: AdminAuthMethod = decoded.method === 'google' ? 'google' : 'password';
    return {
      authenticated: true,
      accessEmail: decoded.email || null,
      authMethod,
      currentSessionId: decoded.jti || null,
      passwordSource: resolved.passwordSource,
    };
  };

  const authHeader = request.headers.get('authorization') || '';
  if (/^Bearer\s+/i.test(authHeader)) {
    const bearer = authHeader.replace(/^Bearer\s+/i, '').trim();
    const res = await validateToken(bearer);
    if (res) return res;
  }

  const cookieToken = readCookie(request, SESSION_COOKIE);
  if (cookieToken) {
    if (!isSameOriginMutation(request, url.origin)) {
      return unauth;
    }
    const res = await validateToken(cookieToken);
    if (res) return res;
  }
  return unauth;
}

async function isAdminAuthenticated(
  request: Request,
  env: Env,
  secrets?: RuntimeSecrets,
  waitUntil?: (p: Promise<unknown>) => void,
): Promise<boolean> {
  const auth = await resolveAdminAuth(request, env, secrets, waitUntil);
  return auth.authenticated;
}

function resolveParserOwner(
  _auth: ResolvedAdminAuth,
  url: URL,
  bodyOwner?: unknown,
): string {
  return sanitizeOwnerId(
    typeof bodyOwner === 'string' && bodyOwner.trim()
      ? bodyOwner
      : url.searchParams.get('owner'),
  );
}

function getEdgeCapabilities(env: Env): EdgeCapabilities {
  return {
    ai_bound: Boolean(env.AI),
    realtime_bound: Boolean(env.REALTIME_HUB),
    turnstile_configured: Boolean(env.TURNSTILE_SITE_KEY?.trim() && env.TURNSTILE_SECRET_KEY?.trim()),
    access_configured: Boolean(env.CF_ACCESS_TEAM_DOMAIN?.trim() && env.CF_ACCESS_AUD?.trim()),
    google_tts_configured: Boolean(env.GOOGLE_TTS_API_KEY?.trim()),
    smart_placement: true,
  };
}

async function verifyApiKeyAuth(request: Request, env: Env): Promise<{ ok: boolean; reason?: string }> {
  await enforceTokenRateLimit(env.DB, request);
  const settings = await getSettings(env.DB, env);
  const suppliedKey =
    request.headers.get('x-api-key')?.trim() ||
    request.headers
      .get('authorization')
      ?.replace(/^(?:Bearer|Apikey)\s+/i, '')
      .trim() ||
    '';
  if (suppliedKey && (await timingSafeEqualStr(suppliedKey, settings.ingest_api_key))) {
    return { ok: true };
  }
  await recordTokenFailure(env.DB, request);
  return { ok: false, reason: 'Thiếu hoặc sai API Key (X-Api-Key / Authorization: Bearer)' };
}

async function verifySepayPullAuth(
  request: Request,
  env: Env,
  waitUntil?: (p: Promise<unknown>) => void,
): Promise<
  | { ok: true; apiKey?: CachedApiKey; corsOrigin?: string | null }
  | { ok: false; status: number; reason: string; extraHeaders?: Record<string, string>; corsOrigin?: string | null }
> {
  const extracted = extractOpenApiToken(request, false);
  if (extracted.queryForbidden) {
    return { ok: false, status: 401, reason: 'Không truyền API Key qua query string' };
  }
  if (extracted.token.startsWith('ppk_')) {
    const res = await authenticateOpenApiKey(request, env, {
      requiredScopes: ['transactions:read'],
      waitUntil,
      enforceTokenRateLimit,
      recordTokenFailure,
    });
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        reason: res.body.error,
        extraHeaders: res.headers,
        corsOrigin: res.corsOrigin,
      };
    }
    return { ok: true, apiKey: res.key, corsOrigin: res.corsOrigin };
  }
  const legacy = await verifyApiKeyAuth(request, env);
  if (!legacy.ok) {
    return { ok: false, status: 401, reason: legacy.reason || 'Unauthorized' };
  }
  return { ok: true };
}

function buildSepayCorsHeaders(corsOrigin?: string | null, extraHeaders?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = { ...extraHeaders };
  if (corsOrigin) {
    out['Access-Control-Allow-Origin'] = corsOrigin;
    out['Access-Control-Expose-Headers'] = 'X-RateLimit-Remaining';
    out['Vary'] = 'Origin';
  }
  return out;
}

async function verifyStaffToken(
  request: Request,
  env: Env,
  recordEmpty = false,
): Promise<{ ok: boolean; allowedBanks: string[]; appTitle: string }> {
  const url = new URL(request.url);
  const supplied =
    request.headers.get('x-staff-token')?.trim() ||
    request.headers
      .get('authorization')
      ?.replace(/^Bearer\s+/i, '')
      .trim() ||
    url.searchParams.get('staff_token')?.trim() ||
    '';
  if (!supplied && !recordEmpty) {
    return { ok: false, allowedBanks: [], appTitle: env.APP_TITLE || 'Pay Personal' };
  }
  await enforceTokenRateLimit(env.DB, request);
  const settings = await getSettings(env.DB, env);
  if (!supplied || !settings.staff_viewer_enabled || !settings.staff_viewer_token) {
    await recordTokenFailure(env.DB, request);
    return { ok: false, allowedBanks: [], appTitle: env.APP_TITLE || 'Pay Personal' };
  }
  const ok = await timingSafeEqualStr(supplied, settings.staff_viewer_token);
  if (!ok) {
    await recordTokenFailure(env.DB, request);
  }
  return {
    ok,
    allowedBanks: ok ? settings.staff_allowed_banks : [],
    appTitle: env.APP_TITLE || 'Pay Personal',
  };
}

function toSepayTransactionDto(tx: TransactionRecord, allowSensitive = true) {
  return {
    id: String(tx.id),
    bank_brand_name: tx.bank_name,
    account_number: tx.account_number || '',
    transaction_date: formatVietnamSqlDateTime(tx.transaction_date),
    amount_out: tx.transaction_type === 'debit' ? String(Math.round(tx.amount)) : '0',
    amount_in: tx.transaction_type === 'credit' ? String(Math.round(tx.amount)) : '0',
    accumulated:
      allowSensitive && tx.balance_after !== null && tx.balance_after !== undefined
        ? String(Math.round(tx.balance_after))
        : '0',
    transaction_content: tx.description || '',
    reference_number: tx.reference_code || '',
    code: tx.order_id || null,
    sub_account: null,
    bank_account_id: tx.bank_code,
  };
}

async function verifyIngestAuth(
  request: Request,
  rawBody: string,
  env: Env,
): Promise<{ ok: boolean; reason?: string }> {
  await enforceTokenRateLimit(env.DB, request);
  const settings = await getSettings(env.DB, env);

  // 1. Check API Key header (X-Api-Key or Authorization: Bearer/Apikey)
  const suppliedKey =
    request.headers.get('x-api-key')?.trim() ||
    request.headers
      .get('authorization')
      ?.replace(/^(?:Bearer|Apikey)\s+/i, '')
      .trim() ||
    '';

  if (suppliedKey && (await timingSafeEqualStr(suppliedKey, settings.ingest_api_key))) {
    return { ok: true };
  }

  // 2. Check HMAC-SHA256 signature header (X-Webhook-Signature or X-SePay-Signature)
  const sigHeader =
    request.headers.get('x-webhook-signature') ||
    request.headers.get('x-sepay-signature') ||
    request.headers.get('x-signature');
  const tsHeader = request.headers.get('x-sepay-timestamp');

  if (sigHeader) {
    const valid = await verifyWebhookSignature(settings.ingest_hmac_secret, rawBody, sigHeader, tsHeader);
    if (valid) return { ok: true };
    await recordTokenFailure(env.DB, request);
    return { ok: false, reason: 'Chữ ký HMAC không hợp lệ' };
  }

  await recordTokenFailure(env.DB, request);
  return { ok: false, reason: 'Thiếu hoặc sai X-Api-Key / X-Webhook-Signature' };
}

function parseInboundWebhookBody(rawBody: string, contentType: string): Record<string, unknown> | null {
  const trimmed = rawBody.trim();
  if (!trimmed) return null;

  const ct = contentType.toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    const safeFormRaw = /[ \r\n\t]/.test(rawBody) ? rawBody.replace(/\+(?=\s*\d)/g, '%2B') : rawBody;
    return Object.fromEntries(new URLSearchParams(safeFormRaw).entries());
  }

  if (trimmed.startsWith('{') || ct.includes('application/json')) {
    try {
      const parsed = JSON.parse(rawBody) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
      if (typeof parsed === 'string') return { message: parsed };
    } catch {
      // Salvage iOS Shortcuts JSON templates containing raw unescaped newlines inside string values
      if (trimmed.startsWith('{')) {
        try {
          const salvaged = JSON.parse(rawBody.replace(/\r?\n/g, '\\n')) as unknown;
          if (salvaged && typeof salvaged === 'object' && !Array.isArray(salvaged)) {
            return salvaged as Record<string, unknown>;
          }
        } catch {
          return null;
        }
      }
      if (ct.includes('application/json')) return null;
    }
  }

  if (ct.includes('text/plain') || !ct) {
    return parseMacroDroidTextEnvelope(rawBody) || { message: rawBody };
  }

  return parseMacroDroidTextEnvelope(rawBody);
}

async function handleApiRequest(
  request: Request,
  env: Env,
  ctx?: ExecutionContext,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const waitUntil = ctx ? (p: Promise<unknown>) => ctx.waitUntil(p) : undefined;

  // ─── Public Health & Auth Routes ─────────────────────────────────────────
  if (method === 'GET' && path === '/api/health') {
    const secrets = await resolveRuntimeSecrets(env.DB, env);
    return json({
      ok: true,
      service: 'pay-personal',
      app_title: env.APP_TITLE || 'Pay Personal',
      password_configured: Boolean(secrets.adminPassword),
    });
  }

  if (method === 'GET' && path === '/api/auth/me') {
    const secrets = await resolveRuntimeSecrets(env.DB, env);
    const [auth, settings] = await Promise.all([
      resolveAdminAuth(request, env, secrets, waitUntil),
      getSettings(env.DB, env),
    ]);
    const googleClientId = resolveGoogleClientId(settings, env);
    return json({
      authenticated: auth.authenticated,
      access_email: auth.accessEmail,
      auth_method: auth.authMethod,
      user_email: auth.accessEmail,
      password_source: auth.passwordSource,
      google_auth_enabled: Boolean(settings.google_auth_enabled && googleClientId),
      google_client_id: googleClientId || null,
      app_title: env.APP_TITLE || 'Pay Personal',
      password_configured: Boolean(secrets.adminPassword),
      generated_admin_password:
        !auth.authenticated && secrets.adminPasswordGenerated && !secrets.adminPasswordClaimed
          ? secrets.adminPassword
          : null,
      turnstile_site_key: env.TURNSTILE_SITE_KEY?.trim() || null,
      edge_capabilities: getEdgeCapabilities(env),
    });
  }

  if (method === 'POST' && path === '/api/auth/claim-bootstrap') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const secrets = await resolveRuntimeSecrets(env.DB, env);
    if (secrets.adminPasswordGenerated && !secrets.adminPasswordClaimed) {
      await markGeneratedAdminPasswordClaimed(env.DB);
    }
    return json({ ok: true, claimed: true });
  }

  if (method === 'POST' && path === '/api/auth/login') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu đăng nhập chéo nguồn bị từ chối' }, 403);
    }
    const secrets = await resolveRuntimeSecrets(env.DB, env);
    if (!secrets.adminPassword) {
      return json(
        { error: 'Chưa cấu hình ADMIN_PASSWORD trên Worker (chạy wrangler secret put ADMIN_PASSWORD)' },
        503,
      );
    }
    const clientIp = getClientIp(request);
    const rate = await checkLoginRateLimit(env.DB, clientIp);
    if (!rate.allowed) {
      return json(
        { error: `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }

    const body = await readJsonBody<{ password?: string; turnstile_token?: string }>(request, 16 * 1024);
    const turnstileError = await enforceTurnstileIfConfigured(
      env,
      body.turnstile_token,
      clientIp,
      url.hostname,
    );
    if (turnstileError) return turnstileError;

    const supplied = String(body.password || '');
    if (!(await verifyAdminPasswordInput(supplied, secrets))) {
      await recordLoginFailure(env.DB, clientIp);
      return json({ error: 'Mật khẩu quản trị không chính xác' }, 401);
    }
    await clearLoginFailures(env.DB, clientIp);
    if (secrets.adminPasswordGenerated && !secrets.adminPasswordClaimed) {
      await markGeneratedAdminPasswordClaimed(env.DB);
    }
    const issued = await issueTrackedAdminSession({
      request,
      env,
      url,
      sessionSecret: secrets.sessionSecret,
      method: 'password',
    });
    return json({ ok: true }, 200, { 'Set-Cookie': issued.cookie });
  }

  if (method === 'POST' && path === '/api/auth/google') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu đăng nhập chéo nguồn bị từ chối' }, 403);
    }
    const clientIp = getClientIp(request);
    const rate = await checkLoginRateLimit(env.DB, clientIp);
    if (!rate.allowed) {
      return json(
        { error: `Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }

    const body = await readJsonBody<{ credential?: string; turnstile_token?: string }>(request, 16 * 1024);
    const turnstileError = await enforceTurnstileIfConfigured(
      env,
      body.turnstile_token,
      clientIp,
      url.hostname,
    );
    if (turnstileError) return turnstileError;

    const settings = await getSettings(env.DB, env);
    const googleClientId = resolveGoogleClientId(settings, env);
    if (!settings.google_auth_enabled) {
      return json({ error: 'Đăng nhập Google đang tắt trong cài đặt cửa hàng' }, 403);
    }
    if (!googleClientId) {
      return json({ error: 'Chưa cấu hình Google OAuth Client ID' }, 400);
    }

    const verified = await verifyGoogleIdToken({
      idToken: String(body.credential || ''),
      expectedClientId: googleClientId,
    });
    if (!verified.ok || !verified.email) {
      await recordLoginFailure(env.DB, clientIp);
      return json({ error: verified.error || 'Xác thực Google ID token thất bại' }, 401);
    }

    const verifiedEmail = verified.email.trim().toLowerCase();
    const allowedEmails = resolveAllowedAdminEmails(settings, env);
    if (allowedEmails.length === 0 || !allowedEmails.includes(verifiedEmail)) {
      await recordLoginFailure(env.DB, clientIp);
      return json({ error: 'Tài khoản Google này chưa nằm trong danh sách email quản trị được phép' }, 403);
    }

    await clearLoginFailures(env.DB, clientIp);
    const secrets = await resolveRuntimeSecrets(env.DB, env);
    if (secrets.adminPasswordGenerated && !secrets.adminPasswordClaimed) {
      await markGeneratedAdminPasswordClaimed(env.DB);
    }
    const issued = await issueTrackedAdminSession({
      request,
      env,
      url,
      sessionSecret: secrets.sessionSecret,
      method: 'google',
      email: verifiedEmail,
    });
    return json({ ok: true, email: verifiedEmail }, 200, { 'Set-Cookie': issued.cookie });
  }

  if (method === 'POST' && path === '/api/auth/logout') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu đăng xuất chéo nguồn bị từ chối' }, 403);
    }
    const cookieToken = readCookie(request, SESSION_COOKIE);
    if (cookieToken) {
      const secrets = await resolveRuntimeSecrets(env.DB, env);
      const decoded = await verifyAdminSessionDecoded(cookieToken, secrets.sessionSecret);
      if (decoded.valid && decoded.jti) {
        await revokeAdminSessionBySessionId(env.DB, decoded.jti);
        await deletePushSubscriptionsForSessions(env.DB, [decoded.jti]);
        await revokeAdminRealtimeSockets(env, { onlySessionIds: [decoded.jti] });
      }
    }
    return json({ ok: true }, 200, {
      'Set-Cookie': buildSessionCookie('', url, 0),
    });
  }

  // ─── Inbound Gateways (Email HTTP & Webhook HTTP) ────────────────────────
  if (method === 'POST' && path === '/api/webhooks/payos') {
    const rawBody = await readBoundedText(request, MAX_JSON_BYTES);
    return ingestPayosWebhook(env, rawBody, waitUntil);
  }

  if (method === 'POST' && path === '/api/ingest/webhook') {
    const rawBody = await readBoundedText(request, MAX_JSON_BYTES);
    const auth = await verifyIngestAuth(request, rawBody, env);
    if (!auth.ok) return json({ error: auth.reason || 'Unauthorized' }, 401);

    const parsedBody = parseInboundWebhookBody(rawBody, request.headers.get('content-type') || '');
    if (!parsedBody) {
      return json({ error: 'Payload không phải JSON hoặc văn bản thông báo hợp lệ' }, 400);
    }

    const outcome = await ingestWebhookJson({
      db: env.DB,
      env,
      rawBody,
      body: parsedBody,
      waitUntil,
    });
    return json({ success: true, ...outcome });
  }

  if (method === 'POST' && path === '/api/ingest/email') {
    const contentType = (request.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('application/json')) {
      const rawBody = await readBoundedText(request, MAX_EMAIL_BYTES);
      const auth = await verifyIngestAuth(request, rawBody, env);
      if (!auth.ok) return json({ error: auth.reason || 'Unauthorized' }, 401);
      let body: Record<string, string>;
      try {
        const parsed = JSON.parse(rawBody) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return json({ error: 'Payload JSON email không hợp lệ' }, 400);
        }
        body = parsed as Record<string, string>;
      } catch {
        return json({ error: 'Payload JSON email không hợp lệ' }, 400);
      }
      const outcome = await ingestJsonEmail({ db: env.DB, env, body, waitUntil });
      return json({ success: true, ...outcome });
    } else {
      const rawBuffer = await readBoundedBuffer(request, MAX_EMAIL_BYTES);
      const rawText = new TextDecoder().decode(rawBuffer);
      const auth = await verifyIngestAuth(request, rawText, env);
      if (!auth.ok) return json({ error: auth.reason || 'Unauthorized' }, 401);
      const outcome = await ingestRawMimeEmail({ db: env.DB, env, rawBuffer, waitUntil });
      return json({ success: true, ...outcome });
    }
  }

  if (method === 'POST' && path === '/api/ingest/universal') {
    const rawBody = await readBoundedText(request, MAX_JSON_BYTES);
    const auth = await verifyIngestAuth(request, rawBody, env);
    if (!auth.ok) return json({ error: auth.reason || 'Unauthorized' }, 401);

    const contentType = (request.headers.get('content-type') || '').toLowerCase();
    let payload: unknown = rawBody;
    if (contentType.includes('application/json') || rawBody.trimStart().startsWith('{')) {
      try {
        const parsed = JSON.parse(rawBody) as unknown;
        if (parsed && !Array.isArray(parsed)) {
          payload = parsed;
        } else {
          payload = parseInboundWebhookBody(rawBody, contentType) ?? rawBody;
        }
      } catch {
        payload = parseInboundWebhookBody(rawBody, contentType) ?? rawBody;
      }
    }

    const outcome = await ingestUniversalPayload({
      db: env.DB,
      env,
      rawBody,
      payload,
      source: url.searchParams.get('source'),
      sender: url.searchParams.get('sender'),
      ownerId: url.searchParams.get('owner'),
      waitUntil,
    });
    return json({ success: true, ...outcome });
  }

  // ─── Public Payment Link Checkout & Dynamic QR Image ────────────────────
  const publicPayWsMatch = path.match(/^\/api\/public\/pay\/([a-zA-Z0-9_-]{4,32})\/ws$/);
  if (method === 'GET' && publicPayWsMatch) {
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
      return json({ error: 'Expected Upgrade: websocket' }, 426);
    }
    const originHeader = request.headers.get('origin');
    if (originHeader && originHeader !== url.origin) {
      return json({ error: 'Kết nối WebSocket chéo nguồn bị từ chối' }, 403);
    }
    const cleanSlug = publicPayWsMatch[1].trim().toLowerCase();
    await ensureSchema(env.DB);
    const wsRate = await consumeActionRateLimit(env.DB, `pub_ws:${getClientIp(request)}`, 20, 60);
    if (!wsRate.allowed) {
      return json(
        { error: `Quá nhiều kết nối realtime. Vui lòng thử lại sau ${wsRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(wsRate.retryAfterSec) },
      );
    }
    const exists = await env.DB
      .prepare('SELECT slug FROM payment_links WHERE slug = ? LIMIT 1')
      .bind(cleanSlug)
      .first<{ slug: string }>();
    if (!exists) {
      return json({ error: 'Không tìm thấy liên kết thanh toán' }, 404);
    }
    if (!env.REALTIME_HUB) {
      return json({ error: 'Chưa gắn Durable Object REALTIME_HUB trong cấu hình Worker' }, 503);
    }
    const stub = env.REALTIME_HUB.getByName('default');
    const hubUrl = new URL(request.url);
    hubUrl.searchParams.set('role', 'checkout');
    hubUrl.searchParams.set('slug', cleanSlug);
    return stub.fetch(new Request(hubUrl.toString(), request));
  }

  const publicPayMatch = path.match(/^\/api\/public\/pay\/([a-zA-Z0-9_-]{4,32})$/);
  if (method === 'GET' && publicPayMatch) {
    const settings = await getSettings(env.DB, env);
    const checkout = await getPublicPaymentLinkBySlug(
      env.DB,
      publicPayMatch[1],
      settings.shop_name.trim() || env.APP_TITLE || 'Pay Personal',
      settings,
    );
    if (!checkout) return json({ error: 'Không tìm thấy liên kết thanh toán' }, 404);
    return json({ data: checkout });
  }

  if (method === 'GET' && path === '/api/public/legal') {
    const settings = await getSettings(env.DB, env);
    const legalInfo: PublicLegalInfo = {
      app_title: settings.shop_name.trim() || env.APP_TITLE || 'Pay Personal',
      shop_name: settings.shop_name.trim(),
      shop_tax_id: settings.shop_tax_id.trim(),
      shop_address: settings.shop_address.trim(),
      shop_phone: settings.shop_phone.trim(),
      shop_email: settings.shop_email.trim(),
      shop_refund_policy: settings.shop_refund_policy.trim(),
      checkout_tax_note: settings.checkout_tax_note.trim(),
      policy_version: '1.0',
      features: {
        ai_enabled: Boolean(settings.ai_fallback_enabled || env.AI),
        ai_custom_provider:
          settings.ai_provider === 'openai_compatible' && Boolean(settings.ai_custom_base_url.trim()),
        telegram_enabled: Boolean(
          settings.telegram_enabled && settings.telegram_bot_token.trim() && settings.telegram_chat_id.trim(),
        ),
        google_auth_enabled: Boolean(settings.google_auth_enabled && settings.google_client_id.trim()),
        mcp_enabled: Boolean(settings.mcp_enabled),
        turnstile_enabled: Boolean(env.TURNSTILE_SITE_KEY?.trim() && env.TURNSTILE_SECRET_KEY?.trim()),
      },
    };
    return json({ data: legalInfo });
  }

  if (method === 'GET' && path === '/api/banks') {
    const etag = `"banks-v1-${VIETQR_BANKS.length}-${BANK_APP_DEEPLINKS.length}"`;
    const headers = {
      ETag: etag,
      'Cache-Control': 'public, max-age=86400',
    };
    if (matchesIfNoneMatch(request.headers.get('if-none-match'), etag)) {
      return new Response(null, { status: 304, headers: { ...headers, ...SECURITY_HEADERS } });
    }
    return json(
      {
        banks: VIETQR_BANKS,
        deeplinks: BANK_APP_DEEPLINKS,
        total_banks: VIETQR_BANKS.length,
        total_deeplinks: BANK_APP_DEEPLINKS.length,
      },
      200,
      headers,
    );
  }

  if (method === 'GET' && (path === '/img' || path === '/qr.png' || path === '/api/qr.png')) {
    const bankParam = (url.searchParams.get('bank') || '').trim();
    const accParam = (url.searchParams.get('acc') || url.searchParams.get('account') || '').trim();
    const amountRaw = Number(url.searchParams.get('amount') || 0);
    const normalizedAmount = Number.isFinite(amountRaw) && amountRaw > 0 ? Math.round(amountRaw) : undefined;
    const desParam = (url.searchParams.get('des') || url.searchParams.get('addInfo') || '').trim().slice(0, 80);
    const templateRaw = (url.searchParams.get('template') || 'sepay').trim().toLowerCase();
    const template: QrStudioTemplate =
      templateRaw === 'standee' ||
      templateRaw === 'compact' ||
      templateRaw === 'qronly' ||
      templateRaw === 'halftone'
        ? templateRaw
        : 'sepay';
    const badgeParam = (url.searchParams.get('badge') || '').trim().slice(0, 12);
    const ditherParam = (url.searchParams.get('dither') || '').trim();
    const contrastParam = url.searchParams.has('contrast')
      ? Number(url.searchParams.get('contrast'))
      : undefined;
    const brightnessParam = url.searchParams.has('brightness')
      ? Number(url.searchParams.get('brightness'))
      : undefined;
    const colorModeParam = (url.searchParams.get('colormode') || url.searchParams.get('colorMode') || '').trim();
    const fgParam = (url.searchParams.get('fg') || '').trim();
    const bgParam = (url.searchParams.get('bg') || '').trim();
    const presetIdParam = (url.searchParams.get('preset') || '').trim();

    const resolved = await resolveQrAccountForRequest(request, env, bankParam, accParam, true, waitUntil);
    if (!resolved.ok) return resolved.response;
    const { bank, accountNumber: resolvedAccNumber, accountHolder: resolvedHolder, isAdmin, isOwnedAccount } = resolved;

    const settings = await getSettings(env.DB, env);
    const preset = presetIdParam
      ? settings.halftone_presets.find((p) => p.preset_id === presetIdParam) || null
      : null;
    const shopName = settings.shop_name.trim() || env.APP_TITLE || 'Pay Personal';

    const payload = generateVietQRPayload({
      bin: bank.bin,
      accountNumber: resolvedAccNumber,
      amount: normalizedAmount,
      addInfo: desParam || undefined,
    });

    const normalizedContrast = contrastParam !== undefined && Number.isFinite(contrastParam) ? contrastParam : undefined;
    const normalizedBrightness =
      brightnessParam !== undefined && Number.isFinite(brightnessParam) ? brightnessParam : undefined;
    const etagHash = await sha256Hex(
      JSON.stringify([
        'png-v1',
        payload,
        template,
        bank.code,
        bank.shortName,
        resolvedAccNumber,
        resolvedHolder,
        normalizedAmount ?? 0,
        desParam,
        shopName,
        badgeParam,
        ditherParam,
        normalizedContrast ?? null,
        normalizedBrightness ?? null,
        colorModeParam,
        fgParam,
        bgParam,
        preset
          ? [
              preset.preset_id,
              preset.created_at,
              preset.grid_w,
              preset.dither,
              preset.contrast,
              preset.brightness,
              preset.color_mode,
              preset.fg,
              preset.bg,
              preset.bits_pack,
              preset.rgb_pack ?? null,
            ]
          : null,
      ]),
    );
    const etag = `"${etagHash.slice(0, 32)}"`;
    const cacheControl = isAdmin ? 'private, max-age=300' : 'public, max-age=3600';

    if (matchesIfNoneMatch(request.headers.get('if-none-match'), etag)) {
      return new Response(null, {
        status: 304,
        headers: {
          ETag: etag,
          'Cache-Control': cacheControl,
          'Cross-Origin-Resource-Policy': 'cross-origin',
          ...SECURITY_HEADERS,
        },
      });
    }

    const edgeCache = isOwnedAccount ? getEdgeCache() : undefined;
    const cacheKey = edgeCache
      ? new Request(`https://qr-cache.pay-personal.local/png/v1/${encodeURIComponent(etagHash)}`)
      : undefined;
    if (edgeCache && cacheKey) {
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        return buildEdgeCacheHitResponse(cached, { cacheControl, etag, crossOrigin: true });
      }
    }

    const pngBytes = renderVietQrPng({
      payload,
      template,
      bankCode: bank.code,
      bankShortName: bank.shortName,
      accountNumber: resolvedAccNumber,
      accountHolder: resolvedHolder,
      amount: normalizedAmount,
      addInfo: desParam || undefined,
      shopName,
      badge: badgeParam || undefined,
      dither: ditherParam || undefined,
      contrast: normalizedContrast,
      brightness: normalizedBrightness,
      colorMode: colorModeParam || undefined,
      fgColor: fgParam || undefined,
      bgColor: bgParam || undefined,
      preset,
    });

    const pngBody = pngBytes.buffer.slice(pngBytes.byteOffset, pngBytes.byteOffset + pngBytes.byteLength) as ArrayBuffer;
    await storeInEdgeCache(edgeCache, cacheKey, pngBody.slice(0), 'image/png', 86400, ctx);
    return new Response(pngBody, {
      status: 200,
      headers: {
        'Content-Type': 'image/png',
        ETag: etag,
        'Cache-Control': cacheControl,
        'X-Edge-Cache': edgeCache ? 'MISS' : 'BYPASS',
        'Cross-Origin-Resource-Policy': 'cross-origin',
        ...SECURITY_HEADERS,
      },
    });
  }

  if (method === 'GET' && path === '/api/qr/img') {
    const bankParam = (url.searchParams.get('bank') || '').trim();
    const accParam = (url.searchParams.get('acc') || url.searchParams.get('account') || '').trim();
    const amountRaw = Number(url.searchParams.get('amount') || 0);
    const normalizedAmount = Number.isFinite(amountRaw) && amountRaw > 0 ? Math.round(amountRaw) : undefined;
    const desParam = (url.searchParams.get('des') || url.searchParams.get('addInfo') || '').trim().slice(0, 80);
    const resolved = await resolveQrAccountForRequest(request, env, bankParam, accParam, false, waitUntil);
    if (!resolved.ok) return resolved.response;
    const { bank, accountNumber: resolvedAccNumber, isAdmin, isOwnedAccount } = resolved;

    const payload = generateVietQRPayload({
      bin: bank.bin,
      accountNumber: resolvedAccNumber,
      amount: normalizedAmount,
      addInfo: desParam || undefined,
    });

    const etagHash = await sha256Hex(JSON.stringify(['svg-v1', payload]));
    const etag = `"${etagHash.slice(0, 32)}"`;
    const cacheControl = isAdmin ? 'private, max-age=300' : 'public, max-age=86400';

    if (matchesIfNoneMatch(request.headers.get('if-none-match'), etag)) {
      return new Response(null, {
        status: 304,
        headers: {
          ETag: etag,
          'Cache-Control': cacheControl,
          'Cross-Origin-Resource-Policy': 'cross-origin',
          ...SECURITY_HEADERS,
        },
      });
    }

    const edgeCache = isOwnedAccount ? getEdgeCache() : undefined;
    const cacheKey = edgeCache
      ? new Request(`https://qr-cache.pay-personal.local/svg/v1/${encodeURIComponent(etagHash)}`)
      : undefined;
    if (edgeCache && cacheKey) {
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        return buildEdgeCacheHitResponse(cached, { cacheControl, etag, crossOrigin: true });
      }
    }

    const svg = await QRCode.toString(payload, {
      type: 'svg',
      margin: 1,
      width: 320,
      color: { dark: '#0b1426', light: '#ffffff' },
    });
    await storeInEdgeCache(edgeCache, cacheKey, svg, 'image/svg+xml; charset=utf-8', 86400, ctx);
    return new Response(svg, {
      status: 200,
      headers: {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        ETag: etag,
        'Cache-Control': cacheControl,
        'X-Edge-Cache': edgeCache ? 'MISS' : 'BYPASS',
        'Cross-Origin-Resource-Policy': 'cross-origin',
        ...SECURITY_HEADERS,
      },
    });
  }

  // ─── Open API v1 & WebSocket Hibernation Stream (/api/v1/*) ─────────────
  if (path.startsWith('/api/v1/')) {
    let appTitle = env.APP_TITLE || 'Pay Personal';
    if (method === 'GET' && path === '/api/v1/openapi.json') {
      const settings = await getSettings(env.DB, env);
      appTitle = settings.shop_name.trim() || appTitle;
    }
    return handleOpenApiV1Request(request, env, {
      securityHeaders: SECURITY_HEADERS,
      appTitle,
      waitUntil,
      enforceTokenRateLimit,
      recordTokenFailure,
    });
  }

  // ─── SePay-Compatible Pull API (/api/sepay/* & /userapi/*) ───────────────
  if (method === 'OPTIONS' && (path.startsWith('/api/sepay/') || path.startsWith('/userapi/'))) {
    const reqOrigin = request.headers.get('origin')?.trim() || '*';
    return new Response(null, {
      status: 204,
      headers: {
        ...SECURITY_HEADERS,
        'Access-Control-Allow-Origin': reqOrigin,
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, X-Api-Key, Content-Type',
        'Access-Control-Max-Age': '86400',
        Vary: 'Origin',
      },
    });
  }

  if (
    method === 'GET' &&
    (path === '/api/sepay/transactions/list' ||
      path === '/userapi/transactions/list' ||
      path === '/userapi/v2/transactions')
  ) {
    const auth = await verifySepayPullAuth(request, env, waitUntil);
    if (!auth.ok) {
      return json(
        { status: auth.status, error: auth.reason },
        auth.status,
        buildSepayCorsHeaders(auth.corsOrigin, auth.extraHeaders),
      );
    }
    const sinceIdRaw = url.searchParams.get('since_id');
    const amtInRaw = url.searchParams.get('amount_in');
    const amtOutRaw = url.searchParams.get('amount_out');
    const reqLimit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 50)));
    const fetchLimit = auth.apiKey ? Math.min(200, Math.max(reqLimit, reqLimit * 4)) : reqLimit;
    const rawList = await listSepayApiTransactions(env.DB, {
      account_number: url.searchParams.get('account_number') || undefined,
      transaction_date_min: url.searchParams.get('transaction_date_min') || undefined,
      transaction_date_max: url.searchParams.get('transaction_date_max') || undefined,
      since_id: sinceIdRaw ? Number(sinceIdRaw) : undefined,
      limit: fetchLimit,
      reference_number: url.searchParams.get('reference_number') || undefined,
      amount_in: amtInRaw ? Number(amtInRaw) : undefined,
      amount_out: amtOutRaw ? Number(amtOutRaw) : undefined,
    });
    const list = auth.apiKey
      ? rawList.filter((tx) => isTxVisibleToKey(tx, auth.apiKey!)).slice(0, reqLimit)
      : rawList;
    const allowSensitive = auth.apiKey ? auth.apiKey.allow_sensitive : true;
    return json(
      {
        status: 200,
        error: null,
        messages: { success: true },
        transactions: list.map((tx) => toSepayTransactionDto(tx, allowSensitive)),
      },
      200,
      buildSepayCorsHeaders(auth.corsOrigin),
    );
  }

  const sepayDetailMatch = path.match(/^\/(?:api\/sepay|userapi)\/transactions\/details\/(\d+)$/);
  if (method === 'GET' && sepayDetailMatch) {
    const auth = await verifySepayPullAuth(request, env, waitUntil);
    if (!auth.ok) {
      return json(
        { status: auth.status, error: auth.reason },
        auth.status,
        buildSepayCorsHeaders(auth.corsOrigin, auth.extraHeaders),
      );
    }
    const tx = await getTransactionDetail(env.DB, Number(sepayDetailMatch[1]));
    if (!tx || (auth.apiKey && !isTxVisibleToKey(tx, auth.apiKey))) {
      return json(
        { status: 404, error: 'Transaction not found' },
        404,
        buildSepayCorsHeaders(auth.corsOrigin),
      );
    }
    return json(
      {
        status: 200,
        error: null,
        messages: { success: true },
        transaction: toSepayTransactionDto(tx, auth.apiKey ? auth.apiKey.allow_sensitive : true),
      },
      200,
      buildSepayCorsHeaders(auth.corsOrigin),
    );
  }

  if (
    method === 'GET' &&
    (path === '/api/sepay/bankaccounts/list' || path === '/userapi/bankaccounts/list')
  ) {
    const auth = await verifySepayPullAuth(request, env, waitUntil);
    if (!auth.ok) {
      return json(
        { status: auth.status, error: auth.reason },
        auth.status,
        buildSepayCorsHeaders(auth.corsOrigin, auth.extraHeaders),
      );
    }
    const allAccounts = await listBankAccounts(env.DB);
    const accounts =
      auth.apiKey && auth.apiKey.allowed_banks.length > 0
        ? allAccounts.filter((a) => auth.apiKey!.allowed_banks.includes(a.bank_code.trim().toUpperCase()))
        : allAccounts;
    return json(
      {
        status: 200,
        error: null,
        messages: { success: true },
        bankaccounts: accounts.map((a) => ({
          id: String(a.id),
          bank_short_name: a.bank_name,
          bank_code: a.bank_code,
          account_number: a.account_number,
          account_holder_name: a.account_holder,
          active: '1',
        })),
      },
      200,
      buildSepayCorsHeaders(auth.corsOrigin),
    );
  }

  // ─── Staff / Cashier Read-Only Feed (Hides balance_after & debits) ───────
  if (method === 'GET' && path === '/api/staff/feed') {
    const staff = await verifyStaffToken(request, env, true);
    if (!staff.ok) {
      return json({ error: 'Liên kết thu ngân đã bị tắt hoặc mã truy cập không đúng' }, 401);
    }
    const [allAccounts, transactions] = await Promise.all([
      listBankAccounts(env.DB),
      listStaffCreditTransactions(env.DB, staff.allowedBanks, 40),
    ]);
    const filteredAccounts =
      staff.allowedBanks.length > 0
        ? allAccounts.filter((a) => staff.allowedBanks.includes(a.bank_code.toUpperCase()))
        : allAccounts;
    return json({
      data: {
        app_title: staff.appTitle,
        allowed_banks: staff.allowedBanks,
        bank_accounts: filteredAccounts,
        transactions,
      },
    });
  }

  // ─── Realtime WebSocket & Google TTS (Admin OR valid Staff Token) ────────
  if (method === 'GET' && path === '/api/realtime/ws') {
    const adminAuth = await resolveAdminAuth(request, env, undefined, waitUntil);
    const staff = adminAuth.authenticated
      ? { ok: false, allowedBanks: [] as string[] }
      : await verifyStaffToken(request, env);
    if (!adminAuth.authenticated && !staff.ok) {
      return json({ error: 'Phiên đăng nhập hết hạn hoặc chưa xác thực' }, 401);
    }
    const originHeader = request.headers.get('origin');
    if (originHeader && originHeader !== url.origin) {
      return json({ error: 'Kết nối WebSocket chéo nguồn bị từ chối' }, 403);
    }
    if (!env.REALTIME_HUB) {
      return json({ error: 'Chưa gắn Durable Object REALTIME_HUB trong cấu hình Worker' }, 503);
    }
    const stub = env.REALTIME_HUB.getByName('default');
    const hubUrl = new URL(request.url);
    hubUrl.searchParams.delete('role');
    hubUrl.searchParams.delete('banks');
    hubUrl.searchParams.delete('sid');
    if (!adminAuth.authenticated && staff.ok) {
      hubUrl.searchParams.set('role', 'staff');
      hubUrl.searchParams.set('banks', staff.allowedBanks.join(','));
    } else {
      hubUrl.searchParams.set('role', 'admin');
      if (adminAuth.currentSessionId) {
        hubUrl.searchParams.set('sid', adminAuth.currentSessionId);
      }
    }
    return stub.fetch(new Request(hubUrl.toString(), request));
  }

  if (method === 'GET' && path === '/api/tts') {
    const isAdmin = await isAdminAuthenticated(request, env, undefined, waitUntil);
    const staff = isAdmin ? { ok: false } : await verifyStaffToken(request, env);
    if (!isAdmin && !staff.ok) {
      return json({ error: 'Phiên đăng nhập hết hạn hoặc chưa xác thực' }, 401);
    }
    const rawText = (url.searchParams.get('text') || '').trim();
    const voice = (url.searchParams.get('voice') || 'google-vi').trim();
    if (!rawText || rawText.length > 800) {
      return json({ error: 'Nội dung TTS phải dài từ 1 đến 800 ký tự' }, 400);
    }

    const ttsHash = await sha256Hex(
      JSON.stringify(['tts-v2', voice, Boolean(env.GOOGLE_TTS_API_KEY), rawText]),
    );
    const etag = `"${ttsHash.slice(0, 32)}"`;
    const cacheControl = 'private, max-age=86400';
    if (matchesIfNoneMatch(request.headers.get('if-none-match'), etag)) {
      return new Response(null, {
        status: 304,
        headers: { ETag: etag, 'Cache-Control': cacheControl, ...SECURITY_HEADERS },
      });
    }

    const edgeCache = getEdgeCache();
    const cacheKey = edgeCache
      ? new Request(`https://tts-cache.pay-personal.local/v2/${encodeURIComponent(ttsHash)}`)
      : undefined;
    if (edgeCache && cacheKey) {
      const cached = await edgeCache.match(cacheKey);
      if (cached) {
        return buildEdgeCacheHitResponse(cached, { cacheControl, etag });
      }
    }

    try {
      const audioBytes = await synthesizeVietnameseSpeech({
        text: rawText,
        voice,
        googleApiKey: env.GOOGLE_TTS_API_KEY,
      });
      const bodyBuffer = audioBytes.buffer.slice(
        audioBytes.byteOffset,
        audioBytes.byteOffset + audioBytes.byteLength,
      ) as ArrayBuffer;
      await storeInEdgeCache(edgeCache, cacheKey, bodyBuffer.slice(0), 'audio/mpeg', 604800, ctx);
      return new Response(bodyBuffer, {
        status: 200,
        headers: {
          'Content-Type': 'audio/mpeg',
          ETag: etag,
          'Cache-Control': cacheControl,
          'X-Edge-Cache': edgeCache ? 'MISS' : 'BYPASS',
          ...SECURITY_HEADERS,
        },
      });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Không thể tạo giọng đọc tiếng Việt' },
        502,
      );
    }
  }

  // Static generic MCP App HTML widget shell for isolated sandboxed iframe preview
  if (method === 'GET' && path === '/api/mcp/widget-preview') {
    const uri = (url.searchParams.get('uri') || '').trim();
    const allowed = (Object.values(MCP_WIDGET_URIS) as string[]).includes(uri);
    const html = allowed ? getMcpWidgetHtml(uri) : null;
    if (!html) {
      return json({ error: 'Không tìm thấy widget MCP' }, 404);
    }
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy':
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
      },
    });
  }

  // ─── Web Push (VAPID P-256 + RFC 8291) for Admin & Staff ─────────────────
  if (
    (method === 'GET' && path === '/api/push/vapid-public-key') ||
    (method === 'POST' && (path === '/api/push/subscribe' || path === '/api/push/unsubscribe'))
  ) {
    const adminAuth = await resolveAdminAuth(request, env, undefined, waitUntil);
    let actorRole: 'admin' | 'staff' | null = null;
    let actorSessionId: string | null = null;
    if (adminAuth.authenticated) {
      if (method === 'POST' && !isSameOriginMutation(request, url.origin)) {
        return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
      }
      actorRole = 'admin';
      actorSessionId = adminAuth.currentSessionId;
    } else {
      const staff = await verifyStaffToken(request, env);
      if (staff.ok) {
        actorRole = 'staff';
      }
    }
    if (!actorRole) {
      return json({ error: 'Phiên đăng nhập hết hạn hoặc chưa xác thực' }, 401);
    }

    if (method === 'GET' && path === '/api/push/vapid-public-key') {
      const keys = await getOrCreateVapidKeys(env.DB);
      return json({ data: { public_key: keys.publicKey } });
    }

    const body = await readJsonBody<{
      endpoint?: unknown;
      keys?: { p256dh?: unknown; auth?: unknown };
    }>(request, 16 * 1024);

    if (path === '/api/push/subscribe') {
      const subRate = await consumeActionRateLimit(env.DB, `push_sub:${actorRole}:${getClientIp(request)}`, 15, 60);
      if (!subRate.allowed) {
        return json(
          { error: `Thao tác đăng ký Web Push quá nhanh. Thử lại sau ${subRate.retryAfterSec} giây.` },
          429,
          { 'Retry-After': String(subRate.retryAfterSec) },
        );
      }
      try {
        const subscription = validatePushSubscriptionInput(
          body,
          env.ALLOW_LOCAL_WEBHOOKS === 'true',
        );
        await upsertPushSubscription(env.DB, {
          subscription,
          role: actorRole,
          sessionId: actorSessionId,
          userAgent: request.headers.get('user-agent'),
        });
        return json({ ok: true });
      } catch (err) {
        return json(
          { error: err instanceof Error ? err.message : 'Thông tin đăng ký Web Push không hợp lệ' },
          400,
        );
      }
    }

    const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
    const removed = await removePushSubscriptionByEndpoint(env.DB, endpoint, actorRole);
    return json({ ok: true, removed });
  }

const MAX_VISION_JSON_BYTES = Math.floor(2.2 * 1024 * 1024);

async function handleVisionVerifyReceipt(params: {
  request: Request;
  env: Env;
  settings: Awaited<ReturnType<typeof getSettings>>;
  allowedBanks?: string[];
}): Promise<Response> {
  const body = await readJsonBody<{
    image_data_url?: string;
    expected_order_code?: string;
    expected_amount?: number;
  }>(params.request, MAX_VISION_JSON_BYTES);
  try {
    const result = await verifyTransferReceiptImage({
      db: params.env.DB,
      ai: params.env.AI,
      settings: params.settings,
      allowLocal: params.env.ALLOW_LOCAL_WEBHOOKS === 'true',
      imageDataUrl: body.image_data_url,
      expectedOrderCode: typeof body.expected_order_code === 'string' ? body.expected_order_code : undefined,
      expectedAmount: typeof body.expected_amount === 'number' ? body.expected_amount : undefined,
      allowedBanks: params.allowedBanks,
    });
    return json({ data: result });
  } catch (err) {
    if (err instanceof VisionInputError) {
      return json({ error: err.message }, err.status);
    }
    return json(
      { error: err instanceof Error ? err.message : 'Không thể phân tích ảnh biên lai' },
      502,
    );
  }
}

  // ─── Staff Receipt Image Checker (Workers AI Vision, read-only ledger check) ───
  if (method === 'POST' && path === '/api/staff/verify-receipt') {
    await ensureSchema(env.DB);
    const staff = await verifyStaffToken(request, env, true);
    if (!staff.ok) {
      return json({ error: 'Token thu ngân không hợp lệ hoặc cổng nhân viên đang tắt' }, 401);
    }
    const visRate = await consumeActionRateLimit(env.DB, `vis:${getClientIp(request)}`, 12, 60);
    if (!visRate.allowed) {
      return json(
        { error: `Quá nhiều yêu cầu kiểm tra ảnh. Thử lại sau ${visRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(visRate.retryAfterSec) },
      );
    }
    const settings = await getSettings(env.DB, env);
    return handleVisionVerifyReceipt({
      request,
      env,
      settings,
      allowedBanks: staff.allowedBanks,
    });
  }

  // ─── Admin Authentication Gate for all remaining /api/* routes ───────────
  const adminSecrets = await resolveRuntimeSecrets(env.DB, env);
  const adminAuth = await resolveAdminAuth(request, env, adminSecrets, waitUntil);
  if (!adminAuth.authenticated) {
    return json({ error: 'Phiên đăng nhập hết hạn hoặc chưa xác thực' }, 401);
  }

  await ensureSchema(env.DB);
  const allowLocal = env.ALLOW_LOCAL_WEBHOOKS === 'true';

  if (method === 'GET' && path === '/api/system/version') {
    const force = url.searchParams.get('force') === '1';
    if (force) {
      const rate = await consumeActionRateLimit(env.DB, `ver_force:${getClientIp(request)}`, 6, 60);
      if (!rate.allowed) {
        return json(
          { error: `Kiểm tra phiên bản quá nhanh. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
          429,
          { 'Retry-After': String(rate.retryAfterSec) },
        );
      }
    }
    const status = await checkSystemVersion({ env, force, ctx });
    return json({ data: status });
  }

  if (method === 'GET' && path === '/api/system/diagnostics') {
    const [settings, parserCfg, accounts] = await Promise.all([
      getSettings(env.DB, env),
      getUniversalParserConfig(env.DB),
      listBankAccounts(env.DB),
    ]);
    const cutoff24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
    const [whRes, failDelivRes, skipInbRes] = await env.DB.batch([
      env.DB.prepare('SELECT COUNT(*) AS cnt FROM webhooks WHERE is_active = 1'),
      env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM webhook_deliveries WHERE status IN ('pending', 'dead') AND created_at >= ?",
      ).bind(cutoff24h),
      env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM inbound_events WHERE status = 'skipped' AND received_at >= ?",
      ).bind(cutoff24h),
    ]);
    const countOf = (r: { results?: unknown[] }) =>
      Number(((r.results?.[0] as { cnt?: number } | undefined)?.cnt) || 0);
    const snapshot: SystemDiagnosticsSnapshot = {
      app_version: APP_VERSION,
      upstream_repo: normalizeUpstreamRepo(env.UPSTREAM_REPO),
      generated_at: new Date().toISOString(),
      fts5_active: isFtsAvailable(env.DB),
      strict_email_whitelist: settings.strict_email_whitelist,
      allowed_senders_count: settings.allowed_email_senders.length,
      ai_provider: settings.ai_provider,
      ai_fallback_enabled: settings.ai_fallback_enabled,
      universal_builtin_fallback: parserCfg.builtin_fallback_enabled,
      universal_active_rules_count: parserCfg.rules.filter((r) => r.enabled).length,
      universal_total_rules_count: parserCfg.rules.length,
      bank_accounts_count: accounts.length,
      active_webhooks_count: countOf(whRes),
      failed_deliveries_24h: countOf(failDelivRes),
      skipped_inbound_24h: countOf(skipInbRes),
      mcp_enabled: settings.mcp_enabled,
      staff_viewer_enabled: settings.staff_viewer_enabled,
      edge_capabilities: getEdgeCapabilities(env),
    };
    return json({ data: snapshot });
  }

  if (method === 'POST' && path === '/api/vision/verify-receipt') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const visAdminRate = await consumeActionRateLimit(env.DB, `vis_admin:${getClientIp(request)}`, 20, 60);
    if (!visAdminRate.allowed) {
      return json(
        { error: `Kiểm tra biên lai quá nhanh. Vui lòng thử lại sau ${visAdminRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(visAdminRate.retryAfterSec) },
      );
    }
    const settings = await getSettings(env.DB, env);
    return handleVisionVerifyReceipt({ request, env, settings });
  }

  if (method === 'POST' && path === '/api/vision/scan-menu') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const scanRate = await consumeActionRateLimit(env.DB, `menu_scan:${getClientIp(request)}`, 15, 60);
    if (!scanRate.allowed) {
      return json(
        { error: `Quét menu AI quá nhanh. Vui lòng thử lại sau ${scanRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(scanRate.retryAfterSec) },
      );
    }
    const body = await readJsonBody<{ image_data_url?: string }>(request, MAX_VISION_JSON_BYTES);
    try {
      const settings = await getSettings(env.DB, env);
      const result = await scanMenuImageWithVision({
        ai: env.AI,
        settings,
        allowLocal,
        imageDataUrl: body.image_data_url,
      });
      return json({ data: result });
    } catch (err) {
      if (err instanceof VisionInputError) {
        return json({ error: err.message }, err.status);
      }
      return json(
        { error: err instanceof Error ? err.message : 'Không thể quét menu từ ảnh' },
        502,
      );
    }
  }

  if (method === 'POST' && path === '/api/auth/password') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const pwdRateKey = `pwd:${getClientIp(request)}`;
    const rate = await checkLoginRateLimit(env.DB, pwdRateKey);
    if (!rate.allowed) {
      return json(
        { error: `Quá nhiều yêu cầu xác thực mật khẩu sai. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }
    const body = await readJsonBody<{ current_password?: string; new_password?: string }>(request, 8 * 1024);
    const currentPassword = String(body.current_password || '');
    const newPassword = String(body.new_password || '');
    if (!(await verifyAdminPasswordInput(currentPassword, adminSecrets))) {
      await recordLoginFailure(env.DB, pwdRateKey);
      return json({ error: 'Mật khẩu hiện tại không chính xác' }, 401);
    }
    await clearLoginFailures(env.DB, pwdRateKey);
    try {
      await updateCustomAdminPassword(env.DB, env, newPassword);
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Không thể cập nhật mật khẩu quản trị' },
        400,
      );
    }
    const nextSecrets = await resolveRuntimeSecrets(env.DB, env);
    await revokeOtherAdminSessions(env.DB, null);
    await deleteAllOtherAdminPushSubscriptions(env.DB, null);
    const issued = await issueTrackedAdminSession({
      request,
      env,
      url,
      sessionSecret: nextSecrets.sessionSecret,
      method: adminAuth.authMethod === 'google' ? 'google' : 'password',
      email: adminAuth.accessEmail,
    });
    await revokeAdminRealtimeSockets(env, { exceptSessionId: issued.jti });
    return json({ ok: true }, 200, { 'Set-Cookie': issued.cookie });
  }

  if (method === 'GET' && path === '/api/auth/sessions') {
    return json({ data: await listActiveAdminSessions(env.DB, adminAuth.currentSessionId) });
  }

  if (method === 'POST' && path === '/api/auth/sessions/revoke-others') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const revoked = await revokeOtherAdminSessions(env.DB, adminAuth.currentSessionId);
    await deleteAllOtherAdminPushSubscriptions(env.DB, adminAuth.currentSessionId);
    await revokeAdminRealtimeSockets(env, { exceptSessionId: adminAuth.currentSessionId });
    return json({ ok: true, revoked });
  }

  const adminSessionMatch = path.match(/^\/api\/auth\/sessions\/(\d+)$/);
  if (method === 'DELETE' && adminSessionMatch) {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const { revoked, sessionId } = await revokeAdminSessionByIdWithInfo(env.DB, Number(adminSessionMatch[1]));
    if (!revoked) {
      return json({ error: 'Không tìm thấy phiên đăng nhập hoặc đã bị thu hồi' }, 404);
    }
    if (sessionId) {
      await deletePushSubscriptionsForSessions(env.DB, [sessionId]);
      await revokeAdminRealtimeSockets(env, { onlySessionIds: [sessionId] });
    }
    return json({ ok: true, data: await listActiveAdminSessions(env.DB, adminAuth.currentSessionId) });
  }

  // Dashboard
  if (method === 'GET' && path === '/api/dashboard') {
    return json({ data: await getDashboardSummary(env.DB) });
  }

  // Transactions
  if (method === 'GET' && path === '/api/transactions') {
    const result = await listTransactions(env.DB, {
      page: Number(url.searchParams.get('page') || 1),
      limit: Number(url.searchParams.get('limit') || 30),
      search: url.searchParams.get('search') || undefined,
      bank_code: url.searchParams.get('bank_code') || undefined,
      type: url.searchParams.get('type') || undefined,
      source: url.searchParams.get('source') || undefined,
      webhook_status: url.searchParams.get('webhook_status') || undefined,
      date_from: url.searchParams.get('date_from') || undefined,
      date_to: url.searchParams.get('date_to') || undefined,
    });
    return json(result);
  }

  if (method === 'GET' && path === '/api/transactions/export.csv') {
    const csv = await exportTransactionsCsv(env.DB, {
      search: url.searchParams.get('search') || undefined,
      bank_code: url.searchParams.get('bank_code') || undefined,
      type: url.searchParams.get('type') || undefined,
      source: url.searchParams.get('source') || undefined,
      webhook_status: url.searchParams.get('webhook_status') || undefined,
      date_from: url.searchParams.get('date_from') || undefined,
      date_to: url.searchParams.get('date_to') || undefined,
    });
    return new Response(csv, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="transactions_export.csv"',
        'Cache-Control': 'no-store',
        ...SECURITY_HEADERS,
      },
    });
  }

  if (method === 'POST' && path === '/api/transactions/bulk-delete') {
    const body = await readJsonBody<{ ids?: number[] }>(request);
    const ids = Array.from(
      new Set(
        (Array.isArray(body.ids) ? body.ids : [])
          .map(Number)
          .filter((n) => Number.isInteger(n) && n > 0),
      ),
    ).slice(0, 500);
    if (ids.length > 0) {
      const statements: D1PreparedStatement[] = [];
      for (let i = 0; i < ids.length; i += 90) {
        const chunk = ids.slice(i, i + 90);
        const placeholders = chunk.map(() => '?').join(', ');
        statements.push(
          env.DB.prepare(`DELETE FROM webhook_deliveries WHERE transaction_id IN (${placeholders})`).bind(...chunk),
          env.DB.prepare(`DELETE FROM transactions WHERE id IN (${placeholders})`).bind(...chunk),
        );
      }
      await env.DB.batch(statements);
    }
    return json({ ok: true, deleted: ids.length });
  }

  const txIdMatch = path.match(/^\/api\/transactions\/(\d+)(?:\/(retry))?$/);
  if (txIdMatch) {
    const txId = Number(txIdMatch[1]);
    const action = txIdMatch[2];
    if (method === 'GET' && !action) {
      const detail = await getTransactionDetail(env.DB, txId);
      if (!detail) return json({ error: 'Không tìm thấy giao dịch' }, 404);
      return json({ data: detail });
    }
    if ((method === 'PATCH' || method === 'PUT') && !action) {
      const body = await readJsonBody<Record<string, unknown>>(request);
      let updateRes: Awaited<ReturnType<typeof updateTransaction>>;
      try {
        updateRes = await updateTransaction(env.DB, txId, body);
      } catch (err) {
        if (err instanceof TransactionValidationError) {
          return json({ error: err.message }, 400);
        }
        throw err;
      }
      if (!updateRes) return json({ error: 'Không tìm thấy giao dịch' }, 404);

      const resendWebhooks = body.resend_webhooks === true;
      let needsRefresh = false;
      if (updateRes.core_changed || resendWebhooks) {
        const nowIso = new Date().toISOString();
        const sup = await env.DB
          .prepare(
            "UPDATE webhook_deliveries SET status = 'dead', error_code = 'SUPERSEDED', error_message = 'Đã huỷ bản thử lại cũ do giao dịch được chỉnh sửa', next_attempt_at = ? WHERE transaction_id = ? AND status = 'pending'",
          )
          .bind(nowIso, txId)
          .run();
        if (Number(sup.meta.changes || 0) > 0) {
          needsRefresh = true;
          if (!resendWebhooks) {
            await recomputeTransactionWebhookStatus(env.DB, txId);
          }
        }
      }

      for (const link of updateRes.updated_payment_links) {
        await broadcastRealtimePaymentLink(env, link);
      }

      if (resendWebhooks) {
        needsRefresh = true;
        const settings = await getSettings(env.DB, env);
        await dispatchWebhooksForTransaction(env.DB, updateRes.transaction, settings, allowLocal);
        await syncRealtimeAlarmFromDb(env);
      }

      const finalDetail = needsRefresh
        ? (await getTransactionDetail(env.DB, txId)) || updateRes.transaction
        : updateRes.transaction;
      await broadcastRealtimeTransactionUpdate(env, {
        ...finalDetail,
        raw_data: null,
        deliveries: [],
      });
      return json({ ok: true, data: finalDetail });
    }
    if (method === 'DELETE' && !action) {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM webhook_deliveries WHERE transaction_id = ?').bind(txId),
        env.DB.prepare('DELETE FROM transactions WHERE id = ?').bind(txId),
      ]);
      return json({ ok: true });
    }
    if (method === 'POST' && action === 'retry') {
      const detail = await getTransactionDetail(env.DB, txId);
      if (!detail) return json({ error: 'Không tìm thấy giao dịch' }, 404);
      const settings = await getSettings(env.DB, env);
      await retryTransactionDeliveries(env.DB, detail, settings, allowLocal);
      await syncRealtimeAlarmFromDb(env);
      const updatedDetail = await getTransactionDetail(env.DB, txId);
      if (updatedDetail) {
        await broadcastRealtimeTransactionUpdate(env, {
          ...updatedDetail,
          raw_data: null,
          deliveries: [],
        });
      }
      return json({ ok: true, data: updatedDetail });
    }
  }

  // Inbound Events
  if (method === 'GET' && path === '/api/inbound-events') {
    const summary = url.searchParams.get('view') === 'summary';
    const data = await listInboundEvents(env.DB, {
      channel: url.searchParams.get('channel') || undefined,
      status: url.searchParams.get('status') || undefined,
      limit: Number(url.searchParams.get('limit') || 60),
      includePayload: !summary,
    });
    return json({ data });
  }

  const inboundReadMatch = path.match(/^\/api\/inbound-events\/(\d+)$/);
  if (method === 'GET' && inboundReadMatch) {
    const row = await getInboundEvent(env.DB, Number(inboundReadMatch[1]));
    if (!row) return json({ error: 'Không tìm thấy thư' }, 404);
    const mail = row.channel === 'email' ? parseStoredMail(row.payload_json) : null;
    return json({ data: row, mail });
  }

  const dismissMatch = path.match(/^\/api\/inbound-events\/(\d+)\/dismiss$/);
  if (method === 'POST' && dismissMatch) {
    await env.DB
      .prepare("UPDATE inbound_events SET status = 'confirmed' WHERE id = ?")
      .bind(Number(dismissMatch[1]))
      .run();
    return json({ ok: true });
  }

  // Outbound Webhooks CRUD & Live Test
  if (path === '/api/webhooks') {
    if (method === 'GET') {
      const rules = (await listWebhooks(env.DB)).map((w) => ({
        ...w,
        secret_key: w.secret_key?.trim() ? maskSecretPreview(w.secret_key) : w.secret_key,
        api_key: w.api_key?.trim() ? maskSecretPreview(w.api_key) : w.api_key,
      }));
      return json({ data: rules });
    }
    if (method === 'POST') {
      const body = await readJsonBody<Record<string, unknown>>(request);
      if (!body.name || !body.url) return json({ error: 'Tên và URL là bắt buộc' }, 400);
      try {
        assertAllowedWebhookUrl(String(body.url), allowLocal);
        body.http_method = normalizeWebhookMethod(body.http_method as string | undefined);
        const created = await createWebhook(env.DB, body);
        return json(
          {
            data: {
              ...created,
              secret_key: created.secret_key?.trim() ? maskSecretPreview(created.secret_key) : created.secret_key,
              api_key: created.api_key?.trim() ? maskSecretPreview(created.api_key) : created.api_key,
            },
          },
          201,
        );
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Cấu hình Webhook không hợp lệ' }, 400);
      }
    }
  }

  const whMatch = path.match(/^\/api\/webhooks\/(\d+)(?:\/(test))?$/);
  if (whMatch) {
    const whId = Number(whMatch[1]);
    const sub = whMatch[2];
    if (method === 'PUT' && !sub) {
      const body = await readJsonBody<Record<string, unknown>>(request);
      try {
        if (body.url !== undefined) assertAllowedWebhookUrl(String(body.url), allowLocal);
        if (body.http_method !== undefined) {
          body.http_method = normalizeWebhookMethod(body.http_method as string | undefined);
        }
        const updated = await updateWebhook(env.DB, whId, body, allowLocal);
        if (!updated) return json({ error: 'Webhook không tồn tại' }, 404);
        return json({
          data: {
            ...updated,
            secret_key: updated.secret_key?.trim() ? maskSecretPreview(updated.secret_key) : updated.secret_key,
            api_key: updated.api_key?.trim() ? maskSecretPreview(updated.api_key) : updated.api_key,
          },
        });
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Cấu hình Webhook không hợp lệ' }, 400);
      }
    }
    if (method === 'DELETE' && !sub) {
      await env.DB.batch([
        env.DB.prepare('DELETE FROM webhook_deliveries WHERE webhook_id = ?').bind(whId),
        env.DB.prepare('DELETE FROM webhooks WHERE id = ?').bind(whId),
      ]);
      return json({ ok: true });
    }
    if (method === 'POST' && sub === 'test') {
      const rule = await getWebhookById(env.DB, whId);
      if (!rule) return json({ error: 'Webhook không tồn tại' }, 404);
      const overrides = await readJsonBody<Record<string, unknown>>(request);
      const result = await sendTestWebhook(rule, overrides, allowLocal);
      return json({ data: result });
    }
  }

  // Deliveries
  if (method === 'GET' && path === '/api/deliveries') {
    const data = await listDeliveries(
      env.DB,
      Number(url.searchParams.get('limit') || 60),
      url.searchParams.get('status') || undefined,
    );
    return json({ data });
  }

  const delivMatch = path.match(/^\/api\/deliveries\/(\d+)\/retry$/);
  if (method === 'POST' && delivMatch) {
    const delivId = Number(delivMatch[1]);
    const existingRow = await env.DB
      .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
      .bind(delivId)
      .first<Record<string, unknown>>();
    if (!existingRow) return json({ error: 'Không tìm thấy bản ghi gửi Webhook' }, 404);
    const existingDelivery = mapDeliveryRow(existingRow);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    if (
      existingDelivery.status === 'pending' &&
      existingDelivery.attempt_number === 0 &&
      existingDelivery.next_attempt_at > nowIso
    ) {
      return json({ data: existingDelivery });
    }
    const leaseIso = new Date(nowMs + 30_000).toISOString();
    await env.DB
      .prepare("UPDATE webhook_deliveries SET status = 'pending', attempt_number = 0, next_attempt_at = ? WHERE id = ?")
      .bind(leaseIso, delivId)
      .run();
    const updated = await executeDeliveryById(env.DB, delivId, allowLocal);
    if (!updated) return json({ error: 'Không tìm thấy bản ghi gửi Webhook' }, 404);
    await syncRealtimeAlarmFromDb(env);
    if (updated.transaction_id) {
      const txRow = await env.DB
        .prepare(`SELECT ${TX_SUMMARY_COLUMNS} FROM transactions WHERE id = ?`)
        .bind(updated.transaction_id)
        .first<Record<string, unknown>>();
      if (txRow) {
        await broadcastRealtimeTransactionUpdate(env, { ...mapTransactionRow(txRow), deliveries: [] });
      }
    }
    return json({ data: updated });
  }

  // Bank Accounts (for VietQR)
  if (path === '/api/bank-accounts') {
    if (method === 'GET') {
      return json({ data: await listBankAccounts(env.DB) });
    }
    if (method === 'POST') {
      const body = await readJsonBody<{
        bank_code?: string;
        account_number?: string;
        account_holder?: string;
        default_prefix?: string;
        is_default?: boolean;
      }>(request);
      const bank = findBank(body.bank_code);
      const accNum = normalizeAccountNumber(body.account_number);
      if (!bank || !accNum || !body.account_holder?.trim()) {
        return json({ error: 'Vui lòng chọn ngân hàng, số tài khoản và tên chủ tài khoản' }, 400);
      }
      const nowIso = new Date().toISOString();
      const insertStmt = env.DB
        .prepare(
          `INSERT INTO bank_accounts (
            bank_code, bank_bin, bank_name, account_number, account_holder, default_prefix, is_default, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          bank.code,
          bank.bin,
          bank.shortName,
          accNum,
          body.account_holder.trim().toUpperCase(),
          (body.default_prefix || 'DH').trim().toUpperCase(),
          body.is_default ? 1 : 0,
          nowIso,
        );
      if (body.is_default) {
        await env.DB.batch([
          env.DB.prepare('UPDATE bank_accounts SET is_default = 0'),
          insertStmt,
        ]);
      } else {
        await insertStmt.run();
      }
      invalidateBankAccountsCache(env.DB);
      return json({ data: await listBankAccounts(env.DB) }, 201);
    }
  }

  const bankAccMatch = path.match(/^\/api\/bank-accounts\/(\d+)(?:\/(default))?$/);
  if (bankAccMatch && bankAccMatch[2] === 'default' && method === 'POST') {
    const id = Number(bankAccMatch[1]);
    const exists = await env.DB.prepare('SELECT id FROM bank_accounts WHERE id = ?').bind(id).first<{ id: number }>();
    if (!exists) return json({ error: 'Không tìm thấy tài khoản ngân hàng' }, 404);
    await env.DB.batch([
      env.DB.prepare('UPDATE bank_accounts SET is_default = 0'),
      env.DB.prepare('UPDATE bank_accounts SET is_default = 1 WHERE id = ?').bind(id),
    ]);
    invalidateBankAccountsCache(env.DB);
    return json({ data: await listBankAccounts(env.DB) });
  }
  if (method === 'DELETE' && bankAccMatch && !bankAccMatch[2]) {
    await env.DB.prepare('DELETE FROM bank_accounts WHERE id = ?').bind(Number(bankAccMatch[1])).run();
    invalidateBankAccountsCache(env.DB);
    return json({ ok: true });
  }

  // Payment Links & Order Reconciliation
  if (path === '/api/payment-links') {
    if (method === 'GET') {
      const status = url.searchParams.get('status') || undefined;
      const limit = Number(url.searchParams.get('limit') || 60);
      return json({ data: await listPaymentLinks(env.DB, { status, limit }) });
    }
    if (method === 'POST') {
      const body = await readJsonBody<{
        title?: string;
        order_code?: string;
        customer_name?: string;
        expected_amount?: number;
        discount?: number;
        items?: OrderLineItem[];
        bank_code?: string;
        account_number?: string;
        account_holder?: string;
        expires_in_minutes?: number | null;
        provider?: 'payos';
      }>(request);
      try {
        if (body.provider !== undefined && body.provider !== 'payos') {
          return json({ error: 'Nhà cung cấp không hợp lệ' }, 400);
        }
        if (body.provider === 'payos') {
          const result = await createPayosPaymentLink(env, body, url.origin);
          if (result.data.expires_at) {
            await scheduleRealtimeWakeup(env, Date.parse(result.data.expires_at));
          }
          return json(result, 201);
        }
        const created = await createPaymentLink(env.DB, {
          title: String(body.title || ''),
          order_code: body.order_code,
          customer_name: body.customer_name,
          expected_amount: body.expected_amount,
          discount: body.discount,
          items: body.items,
          bank_code: String(body.bank_code || ''),
          account_number: normalizeAccountNumber(body.account_number),
          account_holder: String(body.account_holder || ''),
          expires_in_minutes: body.expires_in_minutes,
        });
        if (created.expires_at) {
          await scheduleRealtimeWakeup(env, Date.parse(created.expires_at));
        }
        return json({ data: created }, 201);
      } catch (err) {
        return json(
          { error: err instanceof Error ? err.message : 'Không thể tạo link thanh toán' },
          400,
        );
      }
    }
  }

  if (method === 'POST' && path === '/api/halftone/preset') {
    const body = await readJsonBody<Record<string, unknown>>(request);
    const sanitized = sanitizeHalftonePreset(body);
    if (!sanitized) {
      return json({ error: 'Dữ liệu Halftone Preset không hợp lệ' }, 400);
    }
    const settings = await getSettings(env.DB, env);
    const nextList = [
      sanitized,
      ...settings.halftone_presets.filter((p) => p.preset_id !== sanitized.preset_id),
    ].slice(0, 20);
    const updated = await updateSettings(env.DB, { halftone_presets: nextList }, env);
    return json({ ok: true, preset: sanitized, presets: updated.halftone_presets });
  }

  const halftoneDeleteMatch = path.match(/^\/api\/halftone\/preset\/([A-Za-z0-9_-]{1,48})$/);
  if (method === 'DELETE' && halftoneDeleteMatch) {
    const id = halftoneDeleteMatch[1];
    const settings = await getSettings(env.DB, env);
    const nextList = settings.halftone_presets.filter((p) => p.preset_id !== id);
    const updated = await updateSettings(env.DB, { halftone_presets: nextList }, env);
    return json({ ok: true, presets: updated.halftone_presets });
  }

  const payLinkMatch = path.match(/^\/api\/payment-links\/(\d+)(?:\/(cancel))?$/);
  if (payLinkMatch) {
    const linkId = Number(payLinkMatch[1]);
    const action = payLinkMatch[2];
    if (method === 'POST' && action === 'cancel') {
      const updated = await cancelPaymentLink(env.DB, linkId);
      if (!updated) return json({ error: 'Không tìm thấy link thanh toán' }, 404);
      await broadcastRealtimePaymentLink(env, updated);
      return json({ data: updated });
    }
    if (method === 'DELETE' && !action) {
      await env.DB.prepare('DELETE FROM payment_links WHERE id = ?').bind(linkId).run();
      return json({ ok: true });
    }
  }

  // Settings
  if (path === '/api/settings') {
    if (method === 'GET') {
      return json({ data: redactSettingsForClient(await getSettings(env.DB, env)) });
    }
    if (method === 'PUT') {
      const body = await readJsonBody<Record<string, unknown>>(request);
      try {
        const updated = await updateSettings(env.DB, body, env);
        if (
          body.staff_viewer_enabled === false ||
          body.staff_viewer_token !== undefined ||
          body.staff_allowed_banks !== undefined
        ) {
          await revokeStaffRealtimeSockets(env);
          await deleteStaffPushSubscriptions(env.DB);
        }
        if (body.google_auth_enabled === false) {
          const revokedSids = await revokeGoogleAdminSessions(env.DB, null);
          if (revokedSids.length > 0) {
            await deletePushSubscriptionsForSessions(env.DB, revokedSids);
            await revokeAdminRealtimeSockets(env, { onlySessionIds: revokedSids });
          }
        } else if (body.admin_allowed_emails !== undefined && updated.google_auth_enabled) {
          const revokedSids = await revokeGoogleAdminSessions(
            env.DB,
            resolveAllowedAdminEmails(updated, env),
          );
          if (revokedSids.length > 0) {
            await deletePushSubscriptionsForSessions(env.DB, revokedSids);
            await revokeAdminRealtimeSockets(env, { onlySessionIds: revokedSids });
          }
        }
        return json({ data: redactSettingsForClient(updated) });
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Cập nhật cài đặt không hợp lệ' }, 400);
      }
    }
  }

  if (method === 'POST' && path === '/api/settings/rotate-keys') {
    const body = await readJsonBody<{ target?: 'api_key' | 'hmac' | 'both' | 'staff_token' | 'mcp_key' }>(request);
    const target = body.target || 'both';
    const patch: Record<string, string> = {};
    if (target === 'api_key' || target === 'both') patch.ingest_api_key = generateRandomSecret('pp_live_', 16);
    if (target === 'hmac' || target === 'both') patch.ingest_hmac_secret = generateRandomSecret('whsec_', 16);
    if (target === 'staff_token') patch.staff_viewer_token = generateRandomSecret('stf_', 16);
    if (target === 'mcp_key') patch.mcp_api_key = generateRandomSecret('mcp_live_', 16);
    const updated = await updateSettings(env.DB, patch, env);
    if (target === 'staff_token') {
      await revokeStaffRealtimeSockets(env);
      await deleteStaffPushSubscriptions(env.DB);
    }
    return json({ data: redactSettingsForClient(updated) });
  }

  if (method === 'POST' && path === '/api/push/test') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const settings = await getSettings(env.DB, env);
    const res = await sendTestWebPush(env.DB, settings, allowLocal);
    return json({ data: res });
  }

  if (method === 'POST' && path === '/api/settings/test-telegram') {
    const settings = await getSettings(env.DB, env);
    const sampleTx = {
      id: 999999,
      order_id: `${settings.order_prefixes[0] || 'DH'}8888`,
      reference_code: 'FT260000111222',
      amount: 150000,
      bank_code: 'ACB',
      bank_name: 'ACB',
      account_number: '1234567890',
      sender_name: 'TEST PAY PERSONAL',
      transaction_type: 'credit' as const,
      transaction_date: new Date().toISOString(),
      description: `${settings.order_prefixes[0] || 'DH'}8888 kiem tra ket noi Telegram`,
      balance_after: 5000000,
      source: 'webhook',
      webhook_status: 'success',
      raw_data: null,
      created_at: new Date().toISOString(),
    };
    const res = await sendTelegramTransactionAlert(settings, sampleTx);
    return json({ data: res }, res.ok ? 200 : 400);
  }

  // Product / Service Catalog API (SSRF-protected remote sync + JSON mapping + saved preset menu)
  if (method === 'GET' && path === '/api/catalog/items') {
    const settings = await getSettings(env.DB, env);
    return json({ data: await loadMergedCatalog(settings, allowLocal) });
  }

  if (method === 'POST' && path === '/api/catalog/test') {
    const catRate = await consumeActionRateLimit(env.DB, `cat_test:${getClientIp(request)}`, 15, 60);
    if (!catRate.allowed) {
      return json(
        { error: `Kiểm tra API danh mục quá nhanh. Vui lòng thử lại sau ${catRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(catRate.retryAfterSec) },
      );
    }
    const body = await readJsonBody<{
      url?: string;
      api_key?: string;
      mapping?: Partial<CatalogFieldMapping>;
      raw_json?: string;
    }>(request, 256 * 1024);
    try {
      let rawPayload: unknown;
      if (typeof body.raw_json === 'string' && body.raw_json.trim()) {
        try {
          rawPayload = JSON.parse(body.raw_json);
        } catch {
          return json({ error: 'Nội dung JSON dán vào chưa đúng định dạng JSON hợp lệ' }, 400);
        }
      } else {
        const cleanUrl = String(body.url || '').trim();
        const settings = await getSettings(env.DB, env);
        const keyRes = resolveOriginBoundSecret({
          storedUrl: settings.catalog_api_url,
          storedSecret: settings.catalog_api_key,
          targetUrl: cleanUrl,
          submittedSecret: typeof body.api_key === 'string' ? body.api_key : undefined,
          allowLocal,
          secretLabel: 'API Key nguồn sản phẩm',
        });
        rawPayload = await fetchRemoteCatalogPayload(cleanUrl, keyRes.secret, allowLocal);
      }
      const report = inspectCatalogPayload(rawPayload, body.mapping);
      return json({ data: report });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Không kết nối được API danh sách sản phẩm' },
        400,
      );
    }
  }

  if (method === 'POST' && path === '/api/settings/fetch-logo') {
    const logoRate = await consumeActionRateLimit(env.DB, `logo_fetch:${getClientIp(request)}`, 12, 60);
    if (!logoRate.allowed) {
      return json(
        { error: `Tải ảnh logo quá nhanh. Vui lòng thử lại sau ${logoRate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(logoRate.retryAfterSec) },
      );
    }
    const body = await readJsonBody<{ url?: string }>(request, 8 * 1024);
    const cleanUrl = String(body.url || '').trim();
    if (!cleanUrl) {
      return json({ error: 'Vui lòng nhập đường dẫn ảnh logo (https://...)' }, 400);
    }
    try {
      assertAllowedWebhookUrl(cleanUrl, allowLocal);
      const res = await fetch(cleanUrl, {
        method: 'GET',
        headers: {
          Accept: 'image/png,image/jpeg,image/webp,image/*',
          'User-Agent': 'PayPersonal-LogoFetcher/1.0',
        },
        redirect: 'manual',
        signal: AbortSignal.timeout(8000),
      });
      if (res.status >= 300 && res.status < 400) {
        return json({ error: 'Không hỗ trợ chuyển hướng (redirect) khi tải logo' }, 400);
      }
      if (!res.ok) {
        return json({ error: `Không tải được ảnh (mã lỗi ${res.status})` }, 400);
      }
      const rawMime = (res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
      const mime = rawMime === 'image/jpg' ? 'image/jpeg' : rawMime;
      if (mime !== 'image/png' && mime !== 'image/jpeg' && mime !== 'image/webp' && mime !== 'image/gif') {
        return json({ error: 'Chỉ hỗ trợ ảnh PNG, JPG, WebP hoặc GIF trực tiếp' }, 400);
      }
      const bytes = await readResponseBytesBounded(
        res,
        1.5 * 1024 * 1024,
        'Ảnh logo phải nhỏ hơn 1.5 MB',
      );
      if (bytes.byteLength === 0) {
        return json({ error: 'Ảnh logo phải nhỏ hơn 1.5 MB' }, 400);
      }
      if (!matchesImageMagicBytes(mime, bytes)) {
        return json({ error: 'Nội dung tải về không khớp chữ ký nhị phân của định dạng ảnh' }, 400);
      }
      return json({ data: { data_url: `data:${mime};base64,${bytesToBase64(bytes)}` } });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Không tải được ảnh logo từ đường dẫn này' },
        400,
      );
    }
  }

  if (method === 'POST' && path === '/api/settings/ai-models') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const rate = await consumeActionRateLimit(env.DB, `ai_models:${getClientIp(request)}`, 12, 60);
    if (!rate.allowed) {
      return json(
        { error: `Thao tác lấy danh sách model quá nhanh. Thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }
    const settings = await getSettings(env.DB, env);
    const body = await readJsonBody<{ base_url?: string; api_key?: string }>(request, 16 * 1024);
    const targetBaseUrl = (typeof body.base_url === 'string' ? body.base_url : settings.ai_custom_base_url).trim();
    if (!targetBaseUrl) {
      return json({ error: 'Vui lòng nhập Base URL trước khi lấy danh sách model' }, 400);
    }

    let resolvedKey: string;
    try {
      resolveOpenAiEndpoints(targetBaseUrl, allowLocal);
      resolvedKey = resolveSubmittedAiApiKey({
        storedBaseUrl: settings.ai_custom_base_url,
        storedApiKey: settings.ai_custom_api_key,
        targetBaseUrl,
        submittedApiKey: typeof body.api_key === 'string' ? body.api_key : undefined,
        allowLocal,
      }).apiKey;
    } catch (err) {
      return json({ error: err instanceof Error ? err.message : 'Base URL hoặc API Key không hợp lệ' }, 400);
    }

    try {
      const list = await fetchOpenAiCompatibleModels({
        baseUrl: targetBaseUrl,
        apiKey: resolvedKey,
        allowLocal,
      });
      return json({ data: list });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Không lấy được danh sách model từ máy chủ AI' },
        502,
      );
    }
  }

  if (method === 'POST' && path === '/api/settings/test-ai') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const rate = await consumeActionRateLimit(env.DB, `ai_test:${getClientIp(request)}`, 15, 60);
    if (!rate.allowed) {
      return json(
        { error: `Thử nghiệm AI quá nhanh. Thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }
    const settings = await getSettings(env.DB, env);
    const body = await readJsonBody<{
      text?: string;
      sender?: string;
      subject?: string;
      draft_ai?: {
        ai_provider?: AiProviderMode;
        ai_model?: string;
        ai_custom_base_url?: string;
        ai_custom_api_key?: string;
        ai_custom_text_model?: string;
        ai_custom_vision_model?: string;
        ai_workers_fallback?: boolean;
      };
    }>(request, 32 * 1024);

    const draft = body.draft_ai;
    let effectiveSettings = settings;
    if (draft && typeof draft === 'object') {
      const nextProvider: AiProviderMode =
        draft.ai_provider === 'openai_compatible'
          ? 'openai_compatible'
          : draft.ai_provider === 'workers_ai'
            ? 'workers_ai'
            : settings.ai_provider;
      const nextBaseUrl =
        typeof draft.ai_custom_base_url === 'string'
          ? draft.ai_custom_base_url.trim().slice(0, 400)
          : settings.ai_custom_base_url;
      const nextTextModel =
        typeof draft.ai_custom_text_model === 'string'
          ? draft.ai_custom_text_model.trim().slice(0, 160)
          : settings.ai_custom_text_model;
      const nextVisionModel =
        typeof draft.ai_custom_vision_model === 'string'
          ? draft.ai_custom_vision_model.trim().slice(0, 160)
          : settings.ai_custom_vision_model;
      let resolvedKey = settings.ai_custom_api_key;
      try {
        if (nextBaseUrl) {
          resolveOpenAiEndpoints(nextBaseUrl, allowLocal);
        }
        resolvedKey = resolveSubmittedAiApiKey({
          storedBaseUrl: settings.ai_custom_base_url,
          storedApiKey: settings.ai_custom_api_key,
          targetBaseUrl: nextBaseUrl,
          submittedApiKey: typeof draft.ai_custom_api_key === 'string' ? draft.ai_custom_api_key : undefined,
          allowLocal,
        }).apiKey;
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Cấu hình API AI không hợp lệ' }, 400);
      }
      if (nextProvider === 'openai_compatible' && (!nextBaseUrl || !nextTextModel)) {
        return json({ error: 'Vui lòng nhập đủ Base URL và Tên Model trước khi chạy thử API AI riêng' }, 400);
      }
      effectiveSettings = {
        ...settings,
        ai_provider: nextProvider,
        ai_model: typeof draft.ai_model === 'string' && draft.ai_model.trim() ? draft.ai_model.trim() : settings.ai_model,
        ai_custom_base_url: nextBaseUrl,
        ai_custom_api_key: resolvedKey,
        ai_custom_text_model: nextTextModel,
        ai_custom_vision_model: nextVisionModel,
        ai_workers_fallback:
          typeof draft.ai_workers_fallback === 'boolean' ? draft.ai_workers_fallback : settings.ai_workers_fallback,
      };
    }

    const sampleText =
      body.text?.trim() ||
      'MoMo: Bạn vừa nhận được 284.416đ từ PHAM VAN B. Lời nhắn: DH2026 thanh toan hoa don';
    const sampleSender = body.sender?.trim() || 'MoMo';
    const sampleSubject = body.subject?.trim() || '';
    const regexParsed = parseBankNotification({
      sender: sampleSender,
      subject: sampleSubject,
      text: sampleText,
      customPrefixes: effectiveSettings.order_prefixes,
    });

    if (!isAiRuntimeAvailable(env, effectiveSettings)) {
      return json({
        data: {
          ok: false,
          ai_bound: false,
          provider: 'none',
          model: effectiveSettings.ai_model,
          used_ai: false,
          ai_reason: 'Workers AI binding chưa khả dụng ở môi trường hiện tại',
          parsed: regexParsed,
        },
      });
    }

    const t0 = Date.now();
    const aiRes = await classifyWithWorkersAi({
      ai: env.AI,
      model: effectiveSettings.ai_model,
      settings: effectiveSettings,
      allowLocal,
      sender: sampleSender,
      subject: sampleSubject,
      text: sampleText,
      customPrefixes: effectiveSettings.order_prefixes,
      fallback: regexParsed,
    });
    return json({
      data: {
        ok: aiRes.usedAi || (effectiveSettings.ai_provider === 'workers_ai' && Boolean(env.AI)),
        ai_bound: isAiRuntimeAvailable(env, effectiveSettings),
        provider: aiRes.providerUsed,
        model: aiRes.modelUsed,
        used_ai: aiRes.usedAi,
        ai_reason: aiRes.aiReason,
        ai_error: aiRes.aiError,
        latency_ms: Math.max(1, Date.now() - t0),
        endpoint_used: aiRes.endpointUsed,
        parsed: aiRes.result,
      },
    });
  }

  // Admin Parser Sandbox & Simulator
  if (method === 'POST' && path === '/api/sandbox/simulate') {
    const contentType = (request.headers.get('content-type') || '').toLowerCase();
    const commit = url.searchParams.get('commit') === 'true';
    const settings = await getSettings(env.DB, env);

    if (!contentType.includes('application/json')) {
      const rawBuffer = await readBoundedBuffer(request, MAX_EMAIL_BYTES);
      if (commit) {
        const outcome = await ingestRawMimeEmail({ db: env.DB, env, rawBuffer, waitUntil });
        return json({ data: outcome });
      }
      // Dry-run parse .eml
      const PostalMime = (await import('postal-mime')).default;
      const mime = await new PostalMime().parse(rawBuffer);
      const parsed = parseBankEmail({
        from: mime.from?.address || '',
        subject: mime.subject || '',
        text: mime.text || '',
        html: mime.html || '',
        customPrefixes: settings.order_prefixes,
      });
      return json({ data: { status: 'dry_run', parsed } });
    }

    const body = await readJsonBody<{
      mode?: 'email' | 'webhook';
      commit?: boolean;
      from?: string;
      subject?: string;
      text?: string;
      html?: string;
      webhook_payload?: Record<string, unknown>;
    }>(request, MAX_EMAIL_BYTES);
    const shouldCommit = Boolean(body.commit || commit);

    if (body.mode === 'webhook' && body.webhook_payload) {
      if (shouldCommit) {
        const rawStr = JSON.stringify(body.webhook_payload);
        const outcome = await ingestWebhookJson({
          db: env.DB,
          env,
          rawBody: rawStr,
          body: body.webhook_payload,
          waitUntil,
        });
        return json({ data: outcome });
      }
      const wp = unwrapNestedNotificationJson(body.webhook_payload);
      const effectivePrefixes = await resolveMergedOrderPrefixes(env.DB, settings);
      const freeText = String(wp.message || wp.text || wp.body || wp.content || wp.description || '');
      const isBatchCandidate =
        !wp.transaction && wp.transferAmount === undefined && wp.gateway === undefined && wp.amount === undefined;
      const wpSource = typeof wp.source === 'string' && wp.source.trim() ? wp.source : 'webhook';
      const wpOwner =
        typeof wp.owner_id === 'string' ? wp.owner_id : typeof wp.owner === 'string' ? wp.owner : undefined;
      const segments = isBatchCandidate ? splitNotificationBatch(freeText) : [];
      if (segments.length > 1) {
        const titleHint = String(wp.title || wp.subject || '');
        const sender = String(wp.sender || wp.appName || wp.bank || wp.from || titleHint || 'Webhook');
        const batchParsed = await Promise.all(
          segments.map(async (seg) => {
            const segUni = await tryUniversalRulesOverride({
              db: env.DB,
              payload: { ...wp, message: seg, text: seg },
              source: wpSource,
              sender,
              ownerId: wpOwner,
              customPrefixes: effectivePrefixes,
            });
            if (segUni?.stop && segUni.parsed) return segUni.parsed;
            const segParsed = parseBankNotification({
              sender,
              subject: titleHint,
              text: seg,
              customPrefixes: effectivePrefixes,
            });
            if ((!segParsed.is_transaction || segParsed.amount <= 0) && segUni?.validationErrorFallback) {
              return {
                ...segParsed,
                raw_fields: { ...segParsed.raw_fields, _validation_error: segUni.validationErrorFallback },
              };
            }
            return segParsed;
          }),
        );
        return json({
          data: {
            status: 'dry_run',
            message: `Tách được ${batchParsed.length} thông báo từ chuỗi gộp`,
            parsed: batchParsed[0],
            batch_count: batchParsed.length,
            batch_parsed: batchParsed,
          },
        });
      }
      const singleUni = await tryUniversalRulesOverride({
        db: env.DB,
        payload: wp,
        source: wpSource,
        sender: typeof wp.sender === 'string' ? wp.sender : typeof wp.from === 'string' ? wp.from : '',
        ownerId: wpOwner,
        customPrefixes: effectivePrefixes,
      });
      const { parsed: initialParsed, sender: wpSender, subject: wpSubject } = parseWebhookPayload(
        wp,
        effectivePrefixes,
      );
      let parsed: ParsedTransactionResult;
      if (singleUni?.stop && singleUni.parsed) {
        parsed = singleUni.parsed;
      } else {
        parsed =
          isBatchCandidate &&
          settings.ai_fallback_enabled &&
          isAiRuntimeAvailable(env, settings) &&
          shouldInvokeAiFallback(initialParsed, wpSubject || '', freeText)
            ? (
                await classifyWithWorkersAi({
                  ai: env.AI,
                  model: settings.ai_model,
                  settings,
                  allowLocal,
                  sender: wpSender,
                  subject: wpSubject || '',
                  text: freeText,
                  customPrefixes: effectivePrefixes,
                  fallback: initialParsed,
                })
              ).result
            : initialParsed;
        if ((!parsed.is_transaction || parsed.amount <= 0) && singleUni?.validationErrorFallback) {
          parsed = {
            ...parsed,
            raw_fields: { ...parsed.raw_fields, _validation_error: singleUni.validationErrorFallback },
          };
        }
      }
      return json({ data: { status: 'dry_run', parsed, batch_count: 1 } });
    }

    if (shouldCommit) {
      const outcome = await ingestJsonEmail({
        db: env.DB,
        env,
        body: {
          from: body.from,
          subject: body.subject,
          text: body.text,
          html: body.html,
        },
        waitUntil,
      });
      return json({ data: outcome });
    }

    const parsed = parseBankEmail({
      from: body.from || '',
      subject: body.subject || '',
      text: body.text || htmlToCleanText(body.html || ''),
      html: body.html || '',
      customPrefixes: settings.order_prefixes,
    });
    return json({ data: { status: 'dry_run', parsed } });
  }

  // Universal Notification Parser Rules, Testing & Logs
  if (path === '/api/parser/config' && method === 'GET') {
    const ownerId = resolveParserOwner(adminAuth, url);
    const [cfg, settings] = await Promise.all([
      getUniversalParserConfig(env.DB),
      getSettings(env.DB, env),
    ]);
    return json({
      data: filterConfigForOwner(cfg, ownerId),
      presets: UNIVERSAL_PARSER_PRESETS,
      owner_id: ownerId,
      ai_status: buildParserAiStatus(env, settings),
    });
  }

  if (path === '/api/parser/config' && method === 'PUT') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const body = await readJsonBody<{
      owner_id?: string;
      builtin_fallback_enabled?: boolean;
      rules?: Array<Record<string, unknown>>;
      saved_samples?: Array<Record<string, unknown>>;
    }>(request, 512 * 1024);
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const current = await getUniversalParserConfig(env.DB);
    const nowIso = new Date().toISOString();

    let nextRules = current.rules;
    if (Array.isArray(body.rules)) {
      const otherRules = current.rules.filter((r) => sanitizeOwnerId(r.owner_id) !== ownerId);
      const usedIds = new Set(otherRules.map((r) => r.id));
      const sanitizedOwnerRules: UniversalParserRule[] = [];
      for (const rawRule of body.rules.slice(0, 100)) {
        if (!rawRule || typeof rawRule !== 'object') {
          return json({ error: 'Quy tắc không hợp lệ' }, 400);
        }
        const existing =
          typeof rawRule.id === 'string'
            ? current.rules.find((r) => r.id === rawRule.id && sanitizeOwnerId(r.owner_id) === ownerId)
            : undefined;
        const res = sanitizeUniversalParserRuleInput(rawRule, existing, ownerId, nowIso);
        if (res.error || !res.rule) {
          return json({ error: res.error || 'Quy tắc không hợp lệ' }, 400);
        }
        let ruleObj = res.rule;
        if (usedIds.has(ruleObj.id)) {
          ruleObj = {
            ...ruleObj,
            id: `upr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
          };
        }
        usedIds.add(ruleObj.id);
        sanitizedOwnerRules.push(ruleObj);
      }
      nextRules = [...otherRules, ...sanitizedOwnerRules];
    }

    let nextSamples = current.saved_samples;
    if (Array.isArray(body.saved_samples)) {
      const otherSamples = current.saved_samples.filter((s) => sanitizeOwnerId(s.owner_id) !== ownerId);
      const usedSampleIds = new Set(otherSamples.map((s) => s.id));
      const parsedTmp = parseUniversalParserConfigJson(
        JSON.stringify({ saved_samples: body.saved_samples }),
      );
      const ownerSamples: UniversalParserSample[] = parsedTmp.saved_samples.slice(0, 100).map((s) => {
        let sampleId = (s.id || '').trim();
        if (!sampleId || usedSampleIds.has(sampleId)) {
          sampleId = `ups_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
        }
        usedSampleIds.add(sampleId);
        return {
          ...s,
          id: sampleId,
          owner_id: ownerId,
          created_at: s.created_at || nowIso,
        };
      });
      nextSamples = [...otherSamples, ...ownerSamples];
    }

    const nextConfig: UniversalParserConfig = {
      schema_version: current.schema_version,
      builtin_fallback_enabled:
        ownerId === 'default' && typeof body.builtin_fallback_enabled === 'boolean'
          ? body.builtin_fallback_enabled
          : current.builtin_fallback_enabled,
      rules: nextRules,
      saved_samples: nextSamples,
    };
    const saved = await saveUniversalParserConfig(env.DB, nextConfig);
    return json({ data: filterConfigForOwner(saved, ownerId) });
  }

  if (path === '/api/parser/rules' && method === 'POST') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const body = await readJsonBody<Record<string, unknown>>(request, 512 * 1024);
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const cfg = await getUniversalParserConfig(env.DB);
    const ownerCount = cfg.rules.filter((r) => sanitizeOwnerId(r.owner_id) === ownerId).length;
    if (ownerCount >= 100) {
      return json({ error: 'Đã đạt tối đa 100 quy tắc cho mỗi người dùng' }, 400);
    }
    const nowIso = new Date().toISOString();
    const res = sanitizeUniversalParserRuleInput(body, undefined, ownerId, nowIso);
    if (res.error || !res.rule) {
      return json({ error: res.error || 'Quy tắc không hợp lệ' }, 400);
    }
    if (cfg.rules.some((r) => sanitizeOwnerId(r.owner_id) === ownerId && r.id === res.rule!.id)) {
      return json({ error: 'ID quy tắc đã tồn tại' }, 409);
    }
    let createdRule = res.rule;
    if (cfg.rules.some((r) => r.id === createdRule.id)) {
      createdRule = {
        ...createdRule,
        id: `upr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
      };
    }
    const next: UniversalParserConfig = { ...cfg, rules: [...cfg.rules, createdRule] };
    await saveUniversalParserConfig(env.DB, next);
    return json({ data: createdRule });
  }

  const parserRuleActionMatch = path.match(/^\/api\/parser\/rules\/([^/]+)\/(toggle|restore-version)$/);
  if (method === 'POST' && parserRuleActionMatch) {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const ruleId = safeDecodePathSegment(parserRuleActionMatch[1]);
    if (ruleId === null) {
      return json({ error: 'ID quy tắc chứa ký tự URL không hợp lệ' }, 400);
    }
    const action = parserRuleActionMatch[2];
    const body = await readJsonBody<Record<string, unknown>>(request, 16 * 1024).catch(
      () => ({} as Record<string, unknown>),
    );
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const cfg = await getUniversalParserConfig(env.DB);
    const idx = cfg.rules.findIndex((r) => r.id === ruleId && sanitizeOwnerId(r.owner_id) === ownerId);
    if (idx < 0) {
      return json({ error: 'Không tìm thấy quy tắc' }, 404);
    }
    const existing = cfg.rules[idx];
    const nowIso = new Date().toISOString();

    if (action === 'toggle') {
      const updated: UniversalParserRule = {
        ...existing,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : !existing.enabled,
        updated_at: nowIso,
      };
      const rules = [...cfg.rules];
      rules[idx] = updated;
      await saveUniversalParserConfig(env.DB, { ...cfg, rules });
      return json({ data: updated });
    }

    const targetVer = Number(body.version);
    if (!Number.isFinite(targetVer)) {
      return json({ error: 'Thiếu số phiên bản cần khôi phục' }, 400);
    }
    const snap = existing.previous_versions.find((v) => v.version === targetVer);
    if (!snap) {
      return json({ error: 'Không tìm thấy phiên bản quy tắc' }, 404);
    }
    const currentSnapshot: UniversalParserRuleVersion = {
      version: existing.version,
      updated_at: nowIso,
      name: existing.name,
      mode: existing.mode,
      regex_pattern: existing.regex_pattern,
      template_pattern: existing.template_pattern,
      builder_fields: existing.builder_fields,
      field_mappings: existing.field_mappings,
      sources: existing.sources,
      sender_filter: existing.sender_filter,
      include_keywords: existing.include_keywords,
      exclude_keywords: existing.exclude_keywords,
      direction_mode: existing.direction_mode,
      currency: existing.currency,
      bank_code: existing.bank_code,
      bank_name: existing.bank_name,
      priority: existing.priority,
      case_insensitive: existing.case_insensitive,
      required_fields: existing.required_fields,
    };
    const restored: UniversalParserRule = {
      ...existing,
      version: existing.version + 1,
      updated_at: nowIso,
      name: snap.name,
      mode: snap.mode,
      regex_pattern: snap.regex_pattern,
      template_pattern: snap.template_pattern,
      builder_fields: snap.builder_fields,
      field_mappings: snap.field_mappings,
      sources: snap.sources,
      sender_filter: snap.sender_filter,
      include_keywords: snap.include_keywords,
      exclude_keywords: snap.exclude_keywords,
      direction_mode: snap.direction_mode,
      currency: snap.currency,
      bank_code: snap.bank_code,
      bank_name: snap.bank_name,
      priority: snap.priority,
      case_insensitive: snap.case_insensitive,
      required_fields: snap.required_fields,
      previous_versions: [currentSnapshot, ...existing.previous_versions].slice(0, MAX_PREVIOUS_RULE_VERSIONS),
    };
    const rules = [...cfg.rules];
    rules[idx] = restored;
    await saveUniversalParserConfig(env.DB, { ...cfg, rules });
    return json({ data: restored });
  }

  const parserRuleMatch = path.match(/^\/api\/parser\/rules\/([^/]+)$/);
  if (parserRuleMatch && (method === 'PUT' || method === 'DELETE')) {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const ruleId = safeDecodePathSegment(parserRuleMatch[1]);
    if (ruleId === null) {
      return json({ error: 'ID quy tắc chứa ký tự URL không hợp lệ' }, 400);
    }
    if (method === 'PUT') {
      const body = await readJsonBody<Record<string, unknown>>(request, 512 * 1024);
      const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
      const cfg = await getUniversalParserConfig(env.DB);
      const idx = cfg.rules.findIndex((r) => r.id === ruleId && sanitizeOwnerId(r.owner_id) === ownerId);
      if (idx < 0) {
        return json({ error: 'Không tìm thấy quy tắc' }, 404);
      }
      const nowIso = new Date().toISOString();
      const res = sanitizeUniversalParserRuleInput(body, cfg.rules[idx], ownerId, nowIso);
      if (res.error || !res.rule) {
        return json({ error: res.error || 'Quy tắc không hợp lệ' }, 400);
      }
      const rules = [...cfg.rules];
      rules[idx] = res.rule;
      await saveUniversalParserConfig(env.DB, { ...cfg, rules });
      return json({ data: res.rule });
    } else {
      const ownerId = resolveParserOwner(adminAuth, url);
      const cfg = await getUniversalParserConfig(env.DB);
      const nextRules = cfg.rules.filter(
        (r) => !(r.id === ruleId && sanitizeOwnerId(r.owner_id) === ownerId),
      );
      if (nextRules.length === cfg.rules.length) {
        return json({ error: 'Không tìm thấy quy tắc' }, 404);
      }
      await saveUniversalParserConfig(env.DB, { ...cfg, rules: nextRules });
      return json({ success: true });
    }
  }

  if (path === '/api/parser/samples' && method === 'POST') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const body = await readJsonBody<Record<string, unknown>>(request, 512 * 1024);
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const rawMsg = String(body.rawMessage ?? body.raw_message ?? '').trim();
    if (!rawMsg) {
      return json({ error: 'Nội dung thông báo mẫu không được để trống' }, 400);
    }
    const cfg = await getUniversalParserConfig(env.DB);
    const ownerCount = cfg.saved_samples.filter((s) => sanitizeOwnerId(s.owner_id) === ownerId).length;
    if (ownerCount >= 100) {
      return json({ error: 'Đã đạt tối đa 100 mẫu kiểm thử cho mỗi người dùng' }, 400);
    }
    const rawExpAmt = body.expectedAmount ?? body.expected_amount;
    const expAmt =
      rawExpAmt !== null && rawExpAmt !== undefined && Number.isFinite(Number(rawExpAmt)) && Number(rawExpAmt) >= 0
        ? Number(rawExpAmt)
        : null;
    const nowIso = new Date().toISOString();
    const sample: UniversalParserSample = {
      id: `ups_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
      owner_id: ownerId,
      name: String(body.name || 'Mẫu kiểm thử').trim().slice(0, 100) || 'Mẫu kiểm thử',
      source: sanitizeSourceName(typeof body.source === 'string' ? body.source : 'webhook'),
      sender: String(body.sender || '').trim().slice(0, 100),
      rawMessage: rawMsg.slice(0, 4096),
      expectedAmount: expAmt,
      created_at: nowIso,
    };
    await saveUniversalParserConfig(env.DB, {
      ...cfg,
      saved_samples: [sample, ...cfg.saved_samples],
    });
    return json({ data: sample });
  }

  const parserSampleMatch = path.match(/^\/api\/parser\/samples\/([^/]+)$/);
  if (method === 'DELETE' && parserSampleMatch) {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const sampleId = safeDecodePathSegment(parserSampleMatch[1]);
    if (sampleId === null) {
      return json({ error: 'ID mẫu kiểm thử chứa ký tự URL không hợp lệ' }, 400);
    }
    const ownerId = resolveParserOwner(adminAuth, url);
    const cfg = await getUniversalParserConfig(env.DB);
    const nextSamples = cfg.saved_samples.filter(
      (s) => !(s.id === sampleId && sanitizeOwnerId(s.owner_id) === ownerId),
    );
    if (nextSamples.length === cfg.saved_samples.length) {
      return json({ error: 'Không tìm thấy mẫu kiểm thử' }, 404);
    }
    await saveUniversalParserConfig(env.DB, { ...cfg, saved_samples: nextSamples });
    return json({ success: true });
  }

  if (path === '/api/parser/test' && method === 'POST') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const body = await readJsonBody<{
      owner_id?: string;
      payload?: unknown;
      raw_message?: string;
      rawMessage?: string;
      source?: string;
      sender?: string;
      subject?: string;
      ai_mode?: AiTestMode;
      use_ai?: boolean;
      draft_rule?: Record<string, unknown> | null;
      commit?: boolean;
    }>(request, 512 * 1024);
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const settings = await getSettings(env.DB, env);
    const effectivePrefixes = await resolveMergedOrderPrefixes(env.DB, settings);
    const cfg = await getUniversalParserConfig(env.DB);
    const nowIso = new Date().toISOString();

    let draftRule: UniversalParserRule | null = null;
    if (body.draft_rule && typeof body.draft_rule === 'object') {
      const dr = sanitizeUniversalParserRuleInput(
        { id: 'draft_preview', ...body.draft_rule },
        undefined,
        ownerId,
        nowIso,
      );
      if (dr.error || !dr.rule) {
        return json({ error: dr.error || 'draft_rule không hợp lệ' }, 400);
      }
      draftRule = dr.rule;
    }

    const aiMode: AiTestMode =
      body.ai_mode === 'force' || body.ai_mode === 'auto' || body.ai_mode === 'off'
        ? body.ai_mode
        : typeof body.use_ai === 'boolean'
          ? body.use_ai
            ? 'force'
            : 'off'
          : 'auto';

    if (
      (aiMode === 'force' || (aiMode === 'auto' && settings.ai_fallback_enabled)) &&
      isAiRuntimeAvailable(env, settings)
    ) {
      const rate = await consumeActionRateLimit(env.DB, `parser_ai_test:${getClientIp(request)}`, 20, 60);
      if (!rate.allowed) {
        return json(
          { error: `Kiểm thử AI quá nhanh. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
          429,
          { 'Retry-After': String(rate.retryAfterSec) },
        );
      }
    }

    const payloadVal =
      body.payload !== undefined ? body.payload : String(body.raw_message ?? body.rawMessage ?? '');

    if (body.commit) {
      const overrideConfig = draftRule
        ? { ...cfg, builtin_fallback_enabled: false, rules: [draftRule] }
        : undefined;
      const outcome = await ingestUniversalPayload({
        db: env.DB,
        env,
        rawBody: JSON.stringify(payloadVal),
        payload: payloadVal,
        source: body.source,
        sender: body.sender,
        subject: body.subject,
        ownerId,
        draftRule,
        overrideConfig,
        aiMode,
        waitUntil,
      });
      const extractOrder = (desc: string | null) => extractOrderId(desc, effectivePrefixes);
      const legacy_parsed = outcome.parsed ?? universalToLegacyParsed(outcome.universal, extractOrder);
      return json({
        data: {
          ...outcome,
          engine: outcome.universal,
          normalized: outcome.universal.normalized,
          legacy_parsed,
        },
      });
    }

    const evalRes = await evaluateNotificationPipeline({
      db: env.DB,
      env,
      payload: payloadVal,
      source: body.source,
      sender: body.sender,
      subject: body.subject,
      ownerId,
      draftRule,
      aiMode,
      settings,
      config: cfg,
      overridePrefixes: effectivePrefixes,
    });
    return json({
      data: {
        status: 'dry_run',
        engine: evalRes.engine,
        normalized: evalRes.finalNormalized,
        legacy_parsed: evalRes.finalParsed,
        stages: evalRes.stages,
        ai_prompts: evalRes.aiPrompts,
      },
    });
  }

  if (path === '/api/parser/ai-generate' && method === 'POST') {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    const rate = await consumeActionRateLimit(env.DB, `parser_ai_gen:${getClientIp(request)}`, 12, 60);
    if (!rate.allowed) {
      return json(
        { error: `Tạo Regex bằng AI quá nhanh. Vui lòng thử lại sau ${rate.retryAfterSec} giây.` },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }
    const body = await readJsonBody<{
      sample_text?: string;
      raw_message?: string;
      source?: string;
      sender?: string;
      owner_id?: string;
      save?: boolean;
    }>(request, 64 * 1024);
    const sampleText = String(body.sample_text ?? body.raw_message ?? '').trim();
    if (!sampleText) {
      return json({ error: 'Vui lòng nhập nội dung thông báo mẫu (sample_text)' }, 400);
    }
    const ownerId = resolveParserOwner(adminAuth, url, body.owner_id);
    const settings = await getSettings(env.DB, env);
    const gen = await generateRegexRuleWithWorkersAi({
      ai: env.AI,
      settings,
      allowLocal,
      sampleText,
      source: body.source,
      sender: body.sender,
      ownerId,
    });

    let saved = false;
    if (body.save === true && gen.ok && gen.rules.length > 0) {
      const cfg = await getUniversalParserConfig(env.DB);
      const ownerCount = cfg.rules.filter((r) => sanitizeOwnerId(r.owner_id) === ownerId).length;
      if (ownerCount + gen.rules.length > 100) {
        return json({ error: 'Đã đạt tối đa 100 quy tắc cho mỗi người dùng' }, 400);
      }
      const usedIds = new Set(cfg.rules.map((r) => r.id));
      const added = gen.rules.map((r) => {
        let nextRule = r;
        if (usedIds.has(nextRule.id)) {
          nextRule = {
            ...nextRule,
            id: `upr_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
          };
        }
        usedIds.add(nextRule.id);
        return nextRule;
      });
      await saveUniversalParserConfig(env.DB, { ...cfg, rules: [...cfg.rules, ...added] });
      saved = true;
    }

    return json({
      data: {
        ...gen,
        saved,
      },
    });
  }

  if (path === '/api/parser/logs' && method === 'GET') {
    const channel = url.searchParams.get('channel') || undefined;
    const status = url.searchParams.get('status') || undefined;
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 50)));
    const includePayloadParam = url.searchParams.get('include_payload');
    const includePayload = includePayloadParam === '1' || includePayloadParam?.toLowerCase() === 'true';
    const rows = await listInboundEvents(env.DB, {
      channel,
      status,
      limit,
      includePayload,
    });
    return json({ data: rows });
  }

  // Cloudflare Email Routing Auto-Bind for Fixed Domain
  if (method === 'POST' && path === '/api/email-routing/auto-bind') {
    const body = await readJsonBody<{
      domain?: string;
      local_part?: string;
      catch_all?: boolean;
      worker_name?: string;
      api_token?: string;
      backup_forward_to?: string;
    }>(request, 16 * 1024);

    const apiToken = (body.api_token || env.CF_API_TOKEN || '').trim();
    try {
      const bound = await autoBindCloudflareEmailDomain({
        domain: String(body.domain || ''),
        localPart: body.local_part,
        catchAll: Boolean(body.catch_all),
        workerName: body.worker_name?.trim() || env.WORKER_NAME?.trim() || 'pay-personal',
        apiToken,
      });
      const patch: Record<string, unknown> = {
        inbound_email_address: bound.email_address,
      };
      if (body.backup_forward_to !== undefined) {
        patch.email_backup_forward_to = String(body.backup_forward_to).trim();
      }
      const updatedSettings = await updateSettings(env.DB, patch, env);
      return json({
        data: {
          ...bound,
          settings: redactSettingsForClient(updatedSettings),
        },
      });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Tự động gắn domain Email Routing thất bại' },
        400,
      );
    }
  }

  if (method === 'GET' && path === '/api/mcp/oauth/sessions') {
    return json({ data: await listMcpOauthSessions(env.DB) });
  }

  const oauthSessionMatch = path.match(/^\/api\/mcp\/oauth\/sessions\/(\d+)$/);
  if (method === 'DELETE' && oauthSessionMatch) {
    const sessionId = Number(oauthSessionMatch[1]);
    await revokeMcpOauthSession(env.DB, sessionId);
    return json({ ok: true, data: await listMcpOauthSessions(env.DB) });
  }

  if (path === '/api/mcp/oauth/clients') {
    if (method === 'GET') {
      return json({ data: await listMcpOauthClients(env.DB) });
    }
    if (method === 'POST') {
      if (!isSameOriginMutation(request, url.origin)) {
        return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
      }
      const body = await readJsonBody<{
        client_name?: string;
        redirect_uris?: unknown;
        token_endpoint_auth_method?: string;
      }>(request, 32 * 1024);
      const clientName = typeof body.client_name === 'string' ? body.client_name.trim() : '';
      if (!clientName) {
        return json({ error: 'Tên OAuth Client không được để trống' }, 400);
      }
      if (!Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0 || body.redirect_uris.length > 20) {
        return json({ error: 'redirect_uris phải là mảng gồm 1 đến 20 đường dẫn hợp lệ' }, 400);
      }
      const validatedUris: string[] = [];
      try {
        for (const item of body.redirect_uris) {
          validatedUris.push(validateOauthClientRedirectUri(String(item)));
        }
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'redirect_uri không hợp lệ' }, 400);
      }
      const authMethodRaw = body.token_endpoint_auth_method ? String(body.token_endpoint_auth_method).trim() : 'none';
      if (
        authMethodRaw !== 'none' &&
        authMethodRaw !== 'client_secret_post' &&
        authMethodRaw !== 'client_secret_basic'
      ) {
        return json({ error: 'token_endpoint_auth_method không hợp lệ' }, 400);
      }
      try {
        const created = await createManualMcpOauthClient(env.DB, {
          client_name: clientName,
          redirect_uris: validatedUris,
          token_endpoint_auth_method: authMethodRaw,
        });
        return json(
          {
            data: created.client,
            ...(created.clientSecret ? { client_secret: created.clientSecret } : {}),
          },
          201,
        );
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Không thể tạo OAuth Client' }, 400);
      }
    }
  }

  const oauthClientMatch = path.match(/^\/api\/mcp\/oauth\/clients\/([^/]+)$/);
  if (method === 'DELETE' && oauthClientMatch) {
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    let clientId: string;
    try {
      clientId = decodeURIComponent(oauthClientMatch[1]).trim();
    } catch {
      return json({ error: 'client_id không hợp lệ' }, 400);
    }
    const deleted = await deleteMcpOauthClient(env.DB, clientId);
    if (!deleted) {
      return json({ error: 'Không tìm thấy OAuth Client' }, 404);
    }
    return json({ ok: true });
  }

  // ─── Admin Open API Keys Management (/api/open-api/*) ───────────────────
  if (path === '/api/open-api/keys') {
    if (method === 'GET') {
      return json(await listOpenApiKeysAdmin(env, url.origin));
    }
    if (method === 'POST') {
      if (!isSameOriginMutation(request, url.origin)) {
        return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
      }
      const body = await readJsonBody<Record<string, unknown>>(request);
      try {
        return json(await createOpenApiKeyAdmin(env, body), 201);
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Không thể tạo API Key' }, 400);
      }
    }
  }

  const openApiKeyMatch = path.match(/^\/api\/open-api\/keys\/(\d+)(?:\/(test-event))?$/);
  if (openApiKeyMatch) {
    const keyId = Number(openApiKeyMatch[1]);
    const action = openApiKeyMatch[2];
    if (!isSameOriginMutation(request, url.origin)) {
      return json({ error: 'Yêu cầu chéo nguồn bị từ chối' }, 403);
    }
    if (method === 'PATCH' && !action) {
      const body = await readJsonBody<Record<string, unknown>>(request);
      try {
        const updated = await updateOpenApiKeyAdmin(env, keyId, body);
        if (!updated) return json({ error: 'Không tìm thấy API Key' }, 404);
        return json({ data: updated });
      } catch (err) {
        return json({ error: err instanceof Error ? err.message : 'Cấu hình API Key không hợp lệ' }, 400);
      }
    }
    if (method === 'DELETE' && !action) {
      const deleted = await deleteOpenApiKeyAdmin(env, keyId);
      if (!deleted) return json({ error: 'Không tìm thấy API Key' }, 404);
      return json({ ok: true });
    }
    if (method === 'POST' && action === 'test-event') {
      const body = await readJsonBody<Record<string, unknown>>(request);
      const res = await sendOpenApiTestEventAdmin(env, keyId, body);
      if (!res) return json({ error: 'Không tìm thấy API Key' }, 404);
      return json(res);
    }
  }

  return json({ error: 'API endpoint không tồn tại' }, 404);
}

export default {
  async fetch(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const waitUntil = ctx ? (p: Promise<unknown>) => ctx.waitUntil(p) : undefined;
    if (url.pathname === '/openapi.json') {
      const reqMethod = request.method.toUpperCase();
      const openApiCorsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept',
        'Access-Control-Max-Age': '86400',
      };
      if (reqMethod === 'OPTIONS') {
        return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, ...openApiCorsHeaders } });
      }
      if (reqMethod !== 'GET') {
        return json({ error: 'Method Not Allowed' }, 405, { Allow: 'GET, OPTIONS', ...openApiCorsHeaders });
      }
      const settings = await getSettings(env.DB, env);
      const spec = buildOpenApiSpec(
        url.origin,
        settings.shop_name.trim() || env.APP_TITLE || 'Pay Personal',
        settings,
      );
      return json(spec, 200, openApiCorsHeaders);
    }
    const gptActionMatch = url.pathname.match(/^\/api\/gpt\/actions\/([^/]+)$/);
    if (gptActionMatch) {
      try {
        const toolName = safeDecodePathSegment(gptActionMatch[1]);
        if (toolName === null) {
          return json({ ok: false, error: 'Tên action không hợp lệ (lỗi mã hoá URL)' }, 400);
        }
        const isSameOriginAdmin =
          request.method.toUpperCase() === 'POST'
            ? await isAdminAuthenticated(request, env, undefined, waitUntil)
            : false;
        return await handleGptActionRequest(request, env, toolName, ctx, isSameOriginAdmin);
      } catch (err) {
        console.error('[pay-personal] Unhandled GPT Action error:', err);
        return json({ ok: false, error: 'Internal GPT Action error' }, 500);
      }
    }
    if (
      url.pathname.startsWith('/.well-known/oauth-') ||
      url.pathname === '/.well-known/openid-configuration' ||
      url.pathname.startsWith('/oauth/')
    ) {
      try {
        const isAdmin =
          url.pathname === '/oauth/authorize'
            ? await isAdminAuthenticated(request, env, undefined, waitUntil)
            : false;
        return await handleOauthRequest(request, env, isAdmin);
      } catch (err) {
        console.error('[pay-personal] Unhandled OAuth error:', err);
        return json({ error: 'server_error', error_description: 'Internal OAuth error' }, 500);
      }
    }
    if (url.pathname === '/mcp' || url.pathname === '/api/mcp') {
      try {
        const isSameOriginAdmin =
          request.method.toUpperCase() === 'POST'
            ? await isAdminAuthenticated(request, env, undefined, waitUntil)
            : false;
        return await handleMcpRequest(request, env, ctx, isSameOriginAdmin);
      } catch (err) {
        console.error('[pay-personal] Unhandled MCP error:', err);
        return json({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'Internal MCP error' } }, 500);
      }
    }
    if (
      url.pathname.startsWith('/api/') ||
      url.pathname.startsWith('/userapi/') ||
      url.pathname === '/img' ||
      url.pathname === '/qr.png'
    ) {
      try {
        return await handleApiRequest(request, env, ctx);
      } catch (err) {
        if (err instanceof HttpError) {
          return json({ error: err.message }, err.status, err.extraHeaders);
        }
        console.error('[pay-personal] Unhandled API error:', err);
        return json({ error: 'Lỗi máy chủ nội bộ' }, 500);
      }
    }

    if (env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      const secured = withSecurityHeaders(assetRes);
      if (url.pathname === '/sw.js') {
        const headers = new Headers(secured.headers);
        headers.set('Cache-Control', 'no-cache, no-store, must-revalidate');
        headers.set('Service-Worker-Allowed', '/');
        return new Response(secured.body, {
          status: secured.status,
          statusText: secured.statusText,
          headers,
        });
      }
      if (url.pathname === '/manifest.webmanifest') {
        const headers = new Headers(secured.headers);
        headers.set('Content-Type', 'application/manifest+json; charset=utf-8');
        return new Response(secured.body, {
          status: secured.status,
          statusText: secured.statusText,
          headers,
        });
      }
      return secured;
    }

    return json({
      service: 'pay-personal',
      message: 'Worker đang chạy. Biên dịch giao diện React bằng pnpm build để phục vụ Admin UI.',
    });
  },

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    try {
      const rawBuffer = await new Response(message.raw).arrayBuffer();
      if (rawBuffer.byteLength > MAX_EMAIL_BYTES) {
        console.warn('[pay-personal] Rejected oversized inbound email:', rawBuffer.byteLength);
        return;
      }
      const outcome = await ingestRawMimeEmail({
        db: env.DB,
        env,
        rawBuffer,
        envelopeFrom: message.from,
        envelopeTo: message.to,
        trustedAuthResults: message.headers?.get('authentication-results') || undefined,
        isExternalSmtp: true,
        waitUntil: (p) => ctx?.waitUntil(p),
      });

      if (outcome.status === 'rejected_spoof') {
        message.setReject?.(outcome.message || 'SPF/DKIM/DMARC alignment failed');
        return;
      }

      const settings = await getSettings(env.DB, env);
      const backupTo = settings.email_backup_forward_to?.trim();
      const envelopeToLower = (message.to || '').trim().toLowerCase();
      if (
        backupTo &&
        backupTo.toLowerCase() !== envelopeToLower &&
        typeof message.forward === 'function'
      ) {
        const fwdPromise = Promise.resolve(message.forward(backupTo)).catch((err) => {
          console.warn('[pay-personal] Backup email forward failed:', err);
        });
        if (ctx?.waitUntil) ctx.waitUntil(fwdPromise);
        else await fwdPromise;
      }
    } catch (err) {
      console.error('[pay-personal] Error processing inbound email:', err);
    }
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const allowLocal = env.ALLOW_LOCAL_WEBHOOKS === 'true';
    const work = Promise.all([
      retryDueDeliveries(env.DB, allowLocal, async (txId) => {
        const row = await env.DB
          .prepare(`SELECT ${TX_SUMMARY_COLUMNS} FROM transactions WHERE id = ?`)
          .bind(txId)
          .first<Record<string, unknown>>();
        if (row) {
          await broadcastRealtimeTransactionUpdate(env, { ...mapTransactionRow(row), deliveries: [] });
        }
      }),
      expireDuePaymentLinks(env.DB).then(async (expired) => {
        if (expired.length > 0) {
          await Promise.all(expired.map((link) => broadcastRealtimePaymentLink(env, link)));
        }
      }),
      pruneExpiredAuthArtifacts(env.DB),
    ]).then(() => syncRealtimeAlarmFromDb(env));
    if (ctx?.waitUntil) ctx.waitUntil(work);
    await work;
  },
} satisfies ExportedHandler<Env>;
