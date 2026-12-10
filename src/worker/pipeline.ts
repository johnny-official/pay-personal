import PostalMime from 'postal-mime';
import { buildStoredMailPayload } from '../shared/mail';
import type {
  AiTestMode,
  AppSettings,
  DuplicateCheckPreview,
  InboundChannel,
  NotificationPipelineStages,
  ParsedTransactionResult,
  TransactionRecord,
  UniversalParsedTransaction,
  UniversalParserConfig,
  UniversalParserEngineResult,
  UniversalParserRule,
} from '../shared/types';
import {
  adaptInputSource,
  buildAiRuleGeneratorPrompt,
  runUniversalParserEngine,
  sanitizeOwnerId,
  sanitizeSourceName,
  universalFromLegacyParsed,
  universalToLegacyParsed,
  validateUniversalOutput,
} from '../shared/universal-parser';
import { findBank } from '../shared/banks';
import { normalizeAccountNumber } from '../shared/vietqr';
import {
  buildAiClassifierPrompts,
  classifyWithWorkersAi,
  isAiRuntimeAvailable,
  shouldInvokeAiFallback,
} from './ai-classifier';
import { sha256Hex } from './crypto';
import {
  ensureSchema,
  getSettings,
  getTransactionDetail,
  getUniversalParserConfig,
  mapTransactionRow,
  reconcilePaymentLinkForTransaction,
  TX_SUMMARY_COLUMNS,
} from './db';
import { dispatchWebhooksForTransaction } from './dispatcher';
import type { Env } from './env';
import { getActiveApiKeyOrderPrefixes } from './open-api';
import {
  extractForwardConfirmation,
  extractOrderId,
  htmlToCleanText,
  parseBankEmail,
  parseBankNotification,
  splitNotificationBatch,
} from './parser';
import {
  broadcastRealtimePaymentLink,
  broadcastRealtimeTransaction,
  broadcastRealtimeTransactionUpdate,
  syncRealtimeAlarmFromDb,
} from './realtime';
import { dispatchTransactionWebPush } from './web-push';

export async function resolveMergedOrderPrefixes(db: D1Database, settings: AppSettings): Promise<string[]> {
  const apiPrefixes = await getActiveApiKeyOrderPrefixes(db);
  if (apiPrefixes.length === 0) return settings.order_prefixes;
  return Array.from(new Set([...settings.order_prefixes, ...apiPrefixes]));
}

async function maybeRefineWithAi(params: {
  env: Env;
  settings: AppSettings;
  sender: string;
  subject: string;
  text: string;
  parsed: ParsedTransactionResult;
  customPrefixes?: string[];
}): Promise<ParsedTransactionResult> {
  const { env, settings, sender, subject, text, parsed, customPrefixes } = params;
  if (!settings.ai_fallback_enabled || !isAiRuntimeAvailable(env, settings)) return parsed;
  if (!shouldInvokeAiFallback(parsed, subject, text)) return parsed;
  const { result } = await classifyWithWorkersAi({
    ai: env.AI,
    model: settings.ai_model,
    settings,
    allowLocal: env.ALLOW_LOCAL_WEBHOOKS === 'true',
    sender,
    subject,
    text,
    customPrefixes: customPrefixes ?? settings.order_prefixes,
    fallback: parsed,
  });
  return result;
}

const DEDUPE_WINDOW_MS = 10 * 60 * 1000;
const STORED_PAYLOAD_LIMIT = 16000;
const CLEAN_ACC_SQL =
  "REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(UPPER(COALESCE(account_number, '')), ' ', ''), '-', ''), '.', ''), '*', ''), 'X', '')";

function extractAccountTail4(raw: string | null | undefined): string | null {
  const digits = String(raw || '').replace(/\D+/g, '');
  return digits.length >= 4 ? digits.slice(-4) : null;
}

async function saveInboundEmailSnapshot(
  db: D1Database,
  params: {
    externalEventId: string;
    status: string;
    sender: string | null;
    recipient: string | null;
    subject: string | null;
    preview: string;
    payload: string;
    errorMessage: string | null;
    nowIso: string;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO inbound_events (
        channel, external_event_id, status, sender, recipient, subject, preview, payload_json, error_message, received_at, processed_at
      ) VALUES ('email', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(channel, external_event_id) DO UPDATE SET
        payload_json = CASE
          WHEN inbound_events.payload_json IS NULL OR inbound_events.payload_json = '' THEN excluded.payload_json
          ELSE inbound_events.payload_json
        END,
        preview = CASE
          WHEN inbound_events.preview IS NULL OR inbound_events.preview = '' THEN excluded.preview
          ELSE inbound_events.preview
        END`,
    )
    .bind(
      params.externalEventId,
      params.status,
      params.sender,
      params.recipient,
      params.subject,
      params.preview.slice(0, 400),
      params.payload,
      params.errorMessage,
      params.nowIso,
      params.nowIso,
    )
    .run();
}

export interface IngestOutcome {
  status: 'processed' | 'duplicate' | 'skipped' | 'forward_confirmation' | 'rejected_spoof';
  message: string;
  duplicate: boolean;
  event_id?: number;
  transaction?: TransactionRecord | null;
  parsed?: ParsedTransactionResult;
  batch_count?: number;
  processed_count?: number;
  duplicate_count?: number;
  results?: IngestOutcome[];
}

function inboundPreview(subject: string | null | undefined, detail: string): string {
  const body = detail.replace(/\s+/g, ' ').trim();
  const title = (subject || '').replace(/\s+/g, ' ').trim();
  if (!title) return body.slice(0, 400);
  if (!body) return title.slice(0, 400);
  if (body.toLowerCase().startsWith(title.toLowerCase())) return body.slice(0, 400);
  return `${title} — ${body}`.slice(0, 400);
}

function extractPureEmail(raw: string | null | undefined): string {
  if (!raw) return '';
  const m = raw.match(/<([^>]+)>/) || raw.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return m ? (m[1] || m[0]).trim().toLowerCase() : raw.trim().toLowerCase();
}

export async function computeEventKey(
  channel: string,
  explicitEventId: string,
  parsed: ParsedTransactionResult,
): Promise<string> {
  const trimmed = explicitEventId.trim();
  if (trimmed) return trimmed;
  const timeAnchor =
    parsed.transaction_date ||
    (parsed.balance_after !== null && parsed.balance_after !== undefined
      ? `bal:${parsed.balance_after}`
      : `min:${Math.floor(Date.now() / 60000)}`);
  const hash = await sha256Hex(
    `${channel}:${parsed.bank_code}:${parsed.account_number || ''}:${parsed.transaction_type}:${parsed.amount}:${parsed.order_id || ''}:${parsed.reference_code || ''}:${parsed.balance_after ?? ''}:${timeAnchor}`,
  );
  return `derived:${hash.slice(0, 32)}`;
}

export async function previewDuplicateTransaction(params: {
  db: D1Database;
  channel: string;
  externalEventId?: string;
  parsed: ParsedTransactionResult;
}): Promise<DuplicateCheckPreview> {
  const { db, channel, parsed } = params;
  const derivedKey = await computeEventKey(channel, params.externalEventId || '', parsed);

  const existingEv = await db
    .prepare('SELECT id, status, transaction_id FROM inbound_events WHERE channel = ? AND external_event_id = ? LIMIT 1')
    .bind(channel, derivedKey)
    .first<{ id: number; status: string; transaction_id: number | null }>();
  if (existingEv && (existingEv.status === 'processed' || existingEv.status === 'pending' || existingEv.status === 'duplicate')) {
    return {
      would_be_duplicate: true,
      reason: 'idempotency_key',
      matched_transaction_id: existingEv.transaction_id ? Number(existingEv.transaction_id) : null,
      derived_event_key: derivedKey,
    };
  }

  if (!parsed.is_transaction || parsed.amount <= 0) {
    return {
      would_be_duplicate: false,
      reason: null,
      matched_transaction_id: null,
      derived_event_key: derivedKey,
    };
  }

  const roundedAmount = Math.round(parsed.amount);
  const cleanRef = (parsed.reference_code || '').trim();
  const accTail4 = extractAccountTail4(parsed.account_number);
  if (cleanRef.length >= 4) {
    const refDupSql = accTail4
      ? `SELECT id FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?) AND (LENGTH(${CLEAN_ACC_SQL}) < 4 OR SUBSTR(${CLEAN_ACC_SQL}, -4) = ?) LIMIT 1`
      : "SELECT id FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?) LIMIT 1";
    const refDupBinds = accTail4
      ? [parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef, accTail4]
      : [parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef];
    const refDup = await db.prepare(refDupSql).bind(...refDupBinds).first<{ id: number }>();
    if (refDup) {
      return {
        would_be_duplicate: true,
        reason: 'reference_code',
        matched_transaction_id: Number(refDup.id),
        derived_event_key: derivedKey,
      };
    }
  }

  if (parsed.order_id) {
    const windowStartIso = new Date(Date.now() - DEDUPE_WINDOW_MS).toISOString();
    const orderDup = await db
      .prepare(
        'SELECT id FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND order_id = ? AND created_at >= ? LIMIT 1',
      )
      .bind(parsed.bank_code, parsed.transaction_type, roundedAmount, parsed.order_id, windowStartIso)
      .first<{ id: number }>();
    if (orderDup) {
      return {
        would_be_duplicate: true,
        reason: 'order_window_10m',
        matched_transaction_id: Number(orderDup.id),
        derived_event_key: derivedKey,
      };
    }
  }

  return {
    would_be_duplicate: false,
    reason: null,
    matched_transaction_id: null,
    derived_event_key: derivedKey,
  };
}

export async function commitParsedTransaction(params: {
  db: D1Database;
  env: Env;
  channel: InboundChannel | string;
  externalEventId: string;
  sender: string;
  recipient?: string | null;
  subject?: string | null;
  preview: string;
  rawData: string;
  parsed: ParsedTransactionResult;
  settings?: AppSettings;
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<IngestOutcome> {
  const { db, env, channel, sender, recipient, subject, preview, rawData, parsed, waitUntil } = params;
  const settings = params.settings ?? (await (async () => {
    await ensureSchema(db);
    return getSettings(db, env);
  })());
  const nowIso = new Date().toISOString();

  const eventKey = await computeEventKey(String(channel), params.externalEventId, parsed);

  // Layer 1 Idempotency check on (channel, external_event_id): atomic claim via ON CONFLICT DO NOTHING
  const insEv = await db
    .prepare(
      `INSERT INTO inbound_events (
        channel, external_event_id, status, sender, recipient, subject, preview, payload_json, received_at
      ) VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?)
      ON CONFLICT(channel, external_event_id) DO NOTHING`,
    )
    .bind(
      channel,
      eventKey,
      sender || null,
      recipient || null,
      subject || null,
      preview.slice(0, 400),
      rawData.slice(0, STORED_PAYLOAD_LIMIT),
      nowIso,
    )
    .run();

  let eventRowId = Number(insEv.meta.last_row_id);
  if (Number(insEv.meta.changes || 0) === 0) {
    const existingEvent = await db
      .prepare('SELECT id, status, transaction_id FROM inbound_events WHERE channel = ? AND external_event_id = ?')
      .bind(channel, eventKey)
      .first<{ id: number; status: string; transaction_id: number | null }>();

    if (!existingEvent) {
      throw new Error('Không thể đọc bản ghi inbound_events sau xung đột idempotency');
    }
    if (existingEvent.status === 'processed' && existingEvent.transaction_id) {
      const existingTx = await getTransactionDetail(db, Number(existingEvent.transaction_id));
      return {
        status: 'duplicate',
        message: 'Sự kiện đã được xử lý trước đó (trùng idempotency key)',
        duplicate: true,
        event_id: Number(existingEvent.id),
        transaction: existingTx,
        parsed,
      };
    }
    if (
      existingEvent.status === 'pending' ||
      existingEvent.status === 'duplicate' ||
      existingEvent.status === 'skipped'
    ) {
      const existingTx = existingEvent.transaction_id
        ? await getTransactionDetail(db, Number(existingEvent.transaction_id))
        : null;
      return {
        status: 'duplicate',
        message:
          existingEvent.status === 'pending'
            ? 'Sự kiện đang được xử lý đồng thời (trùng idempotency key)'
            : 'Sự kiện đã được xử lý trước đó (trùng idempotency key)',
        duplicate: true,
        event_id: Number(existingEvent.id),
        transaction: existingTx,
        parsed,
      };
    }
    eventRowId = Number(existingEvent.id);
  }

  if (!parsed.is_transaction || parsed.amount <= 0) {
    const customErr = parsed.raw_fields?._validation_error?.trim();
    await db
      .prepare("UPDATE inbound_events SET status = 'skipped', error_message = ?, processed_at = ? WHERE id = ?")
      .bind(customErr || 'Không chứa biến động số dư hợp lệ (số tiền <= 0)', nowIso, eventRowId)
      .run();
    return {
      status: 'skipped',
      message: customErr
        ? `Bỏ qua (lỗi Parser): ${customErr}`
        : 'Bỏ qua: không phải biến động số dư tài chính',
      duplicate: false,
      event_id: eventRowId,
      parsed,
    };
  }

  // Layer 2 Dedupe:
  //   (a) strong reference_code match across channels (bank_code, transaction_type, amount, reference_code)
  //   (b) 10-minute window on (bank_code, transaction_type, amount, order_id) when order_id exists
  const windowStartIso = new Date(Date.now() - DEDUPE_WINDOW_MS).toISOString();
  const roundedAmount = Math.round(parsed.amount);
  const cleanRef = (parsed.reference_code || '').trim();
  const hasStrongRef = cleanRef.length >= 4;
  const accTail4 = extractAccountTail4(parsed.account_number);

  const findRefDup = async () => {
    if (!hasStrongRef) return null;
    const sql = accTail4
      ? `SELECT * FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?) AND (LENGTH(${CLEAN_ACC_SQL}) < 4 OR SUBSTR(${CLEAN_ACC_SQL}, -4) = ?) LIMIT 1`
      : "SELECT * FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?) LIMIT 1";
    const binds = accTail4
      ? [parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef, accTail4]
      : [parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef];
    return db.prepare(sql).bind(...binds).first<Record<string, unknown>>();
  };

  const findWindowDup = async () =>
    parsed.order_id
      ? db
          .prepare(
            'SELECT * FROM transactions WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND order_id = ? AND created_at >= ? LIMIT 1',
          )
          .bind(parsed.bank_code, parsed.transaction_type, roundedAmount, parsed.order_id, windowStartIso)
          .first<Record<string, unknown>>()
      : null;

  const markDuplicate = async (dupRow: Record<string, unknown>, reason: string, message: string): Promise<IngestOutcome> => {
    const dupTx = mapTransactionRow(dupRow);
    await db
      .prepare(
        "UPDATE inbound_events SET status = 'duplicate', transaction_id = ?, error_message = ?, processed_at = ? WHERE id = ?",
      )
      .bind(dupTx.id, reason, nowIso, eventRowId)
      .run();
    return {
      status: 'duplicate',
      message,
      duplicate: true,
      event_id: eventRowId,
      transaction: dupTx,
      parsed,
    };
  };

  const txDateIso = (() => {
    if (parsed.transaction_date) {
      const d = new Date(parsed.transaction_date);
      if (!Number.isNaN(d.getTime())) return d.toISOString();
    }
    return nowIso;
  })();

  const notExistsClauses: string[] = [];
  const notExistsBinds: unknown[] = [];
  if (hasStrongRef) {
    if (accTail4) {
      notExistsClauses.push(
        `NOT EXISTS (
          SELECT 1 FROM transactions
          WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?)
            AND (LENGTH(${CLEAN_ACC_SQL}) < 4 OR SUBSTR(${CLEAN_ACC_SQL}, -4) = ?)
        )`,
      );
      notExistsBinds.push(parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef, accTail4);
    } else {
      notExistsClauses.push(
        `NOT EXISTS (
          SELECT 1 FROM transactions
          WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND UPPER(TRIM(COALESCE(reference_code, ''))) = UPPER(?)
        )`,
      );
      notExistsBinds.push(parsed.bank_code, parsed.transaction_type, roundedAmount, cleanRef);
    }
  }
  if (parsed.order_id) {
    notExistsClauses.push(
      `NOT EXISTS (
        SELECT 1 FROM transactions
        WHERE bank_code = ? AND transaction_type = ? AND amount = ? AND order_id = ? AND created_at >= ?
      )`,
    );
    notExistsBinds.push(parsed.bank_code, parsed.transaction_type, roundedAmount, parsed.order_id, windowStartIso);
  }

  const txInsert =
    notExistsClauses.length > 0
      ? await db
          .prepare(
            `INSERT INTO transactions (
              order_id, reference_code, amount, bank_code, bank_name, account_number,
              sender_name, transaction_type, transaction_date, description, balance_after,
              source, webhook_status, raw_data, created_at
            )
            SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?
            WHERE ${notExistsClauses.join(' AND ')}`,
          )
          .bind(
            parsed.order_id,
            parsed.reference_code,
            roundedAmount,
            parsed.bank_code,
            parsed.bank_name,
            parsed.account_number,
            parsed.sender_name,
            parsed.transaction_type,
            txDateIso,
            parsed.description,
            parsed.balance_after,
            channel,
            rawData.slice(0, STORED_PAYLOAD_LIMIT),
            nowIso,
            ...notExistsBinds,
          )
          .run()
      : await db
          .prepare(
            `INSERT INTO transactions (
              order_id, reference_code, amount, bank_code, bank_name, account_number,
              sender_name, transaction_type, transaction_date, description, balance_after,
              source, webhook_status, raw_data, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
          )
          .bind(
            parsed.order_id,
            parsed.reference_code,
            roundedAmount,
            parsed.bank_code,
            parsed.bank_name,
            parsed.account_number,
            parsed.sender_name,
            parsed.transaction_type,
            txDateIso,
            parsed.description,
            parsed.balance_after,
            channel,
            rawData.slice(0, STORED_PAYLOAD_LIMIT),
            nowIso,
          )
          .run();

  if (notExistsClauses.length > 0 && Number(txInsert.meta.changes || 0) === 0) {
    const refDup = await findRefDup();
    if (refDup) {
      return markDuplicate(
        refDup,
        'Trùng mã tham chiếu giao dịch (reference_code)',
        'Giao dịch trùng mã tham chiếu ngân hàng',
      );
    }
    const winDup = await findWindowDup();
    if (winDup) {
      return markDuplicate(
        winDup,
        'Trùng giao dịch trong cửa sổ 10 phút',
        'Giao dịch trùng lặp trong cửa sổ 10 phút',
      );
    }
  }

  const txId = Number(txInsert.meta.last_row_id);
  const [, createdTxRes] = await db.batch([
    db
      .prepare("UPDATE inbound_events SET status = 'processed', transaction_id = ?, processed_at = ? WHERE id = ?")
      .bind(txId, nowIso, eventRowId),
    db.prepare(`SELECT ${TX_SUMMARY_COLUMNS} FROM transactions WHERE id = ?`).bind(txId),
  ]);

  const createdRow = createdTxRes.results[0] as Record<string, unknown> | undefined;
  const createdTx = createdRow ? mapTransactionRow(createdRow) : null;

  if (createdTx) {
    const matchedLink = await reconcilePaymentLinkForTransaction(db, createdTx).catch((err) => {
      console.error('[pay-personal] Payment link reconcile error:', err);
      return null;
    });
    const allowLocal = env.ALLOW_LOCAL_WEBHOOKS === 'true';
    const dispatchAndSchedule = dispatchWebhooksForTransaction(db, createdTx, settings, allowLocal).then(
      async (deliveryIds) => {
        if (deliveryIds.length > 0) {
          await syncRealtimeAlarmFromDb(env);
        }
        return deliveryIds;
      },
    );
    const pushPromise = dispatchTransactionWebPush(db, createdTx, settings, allowLocal).catch((err) => {
      console.warn('[pay-personal] Web Push dispatch error:', err instanceof Error ? err.message : err);
    });
    const linkBroadcastPromise = matchedLink
      ? broadcastRealtimePaymentLink(env, matchedLink)
      : Promise.resolve();
    if (waitUntil) {
      waitUntil(dispatchAndSchedule);
      waitUntil(pushPromise);
      waitUntil(linkBroadcastPromise);
      const fastTx: TransactionRecord = { ...createdTx, deliveries: [] };
      const initialBroadcastPromise = broadcastRealtimeTransaction(
        env,
        fastTx,
        settings.staff_allowed_banks,
        settings.staff_viewer_enabled,
      );
      waitUntil(initialBroadcastPromise);
      waitUntil(
        (async () => {
          try {
            await dispatchAndSchedule;
          } catch (err) {
            console.error('[pay-personal] Async webhook dispatch error:', err);
          }
          await initialBroadcastPromise;
          try {
            const updatedRow = await db
              .prepare(`SELECT ${TX_SUMMARY_COLUMNS} FROM transactions WHERE id = ?`)
              .bind(txId)
              .first<Record<string, unknown>>();
            if (updatedRow) {
              const updatedTx: TransactionRecord = { ...mapTransactionRow(updatedRow), deliveries: [] };
              await broadcastRealtimeTransactionUpdate(env, updatedTx);
            }
          } catch (err) {
            console.warn(
              '[pay-personal] Post-dispatch realtime update error:',
              err instanceof Error ? err.message : err,
            );
          }
        })(),
      );
      return {
        status: 'processed',
        message: 'Đã ghi nhận giao dịch và kích hoạt webhook',
        duplicate: false,
        event_id: eventRowId,
        transaction: fastTx,
        parsed,
      };
    }
    await Promise.all([dispatchAndSchedule, pushPromise, linkBroadcastPromise]);
  }

  const refreshedTx = await getTransactionDetail(db, txId);
  if (refreshedTx) {
    await broadcastRealtimeTransaction(
      env,
      refreshedTx,
      settings.staff_allowed_banks,
      settings.staff_viewer_enabled,
    );
  }
  return {
    status: 'processed',
    message: 'Đã ghi nhận giao dịch và kích hoạt webhook',
    duplicate: false,
    event_id: eventRowId,
    transaction: refreshedTx,
    parsed,
  };
}

function extractEmailDomain(email: string): string {
  const at = email.lastIndexOf('@');
  return at > 0 ? email.slice(at + 1).trim().toLowerCase() : '';
}

function domainMatches(candidate: string, expected: string): boolean {
  if (!candidate || !expected) return false;
  const c = candidate.toLowerCase().replace(/^\.+|\.+$/g, '');
  const e = expected.toLowerCase().replace(/^\.+|\.+$/g, '');
  return c === e || c.endsWith(`.${e}`);
}

function extractOutermostAuthResults(raw: string | undefined): string {
  if (!raw || !raw.trim()) return '';
  // Fetch Headers.get('authentication-results') joins multiple headers with ', '.
  // Only trust the outermost edge MTA header (first segment before any subsequent "<authserv-id>;").
  return raw.split(/,\s*(?=[a-z0-9._-]+\s*;)/i)[0].trim();
}

function isMimeSenderAligned(mimeDomain: string, envDomain: string, authHeader: string): boolean {
  if (!mimeDomain) return false;
  const auth = authHeader || '';

  // Reject explicit DMARC failure
  if (/\bdmarc=fail\b/i.test(auth)) return false;

  // 1. DMARC pass with matching header.from domain
  for (const m of auth.matchAll(/\bdmarc=pass\b[^;]*?\bheader\.from=([a-z0-9.-]+)/gi)) {
    if (domainMatches(m[1], mimeDomain)) return true;
  }

  // 2. DKIM pass with matching header.i (@domain) or header.d (domain)
  for (const m of auth.matchAll(/\bdkim=pass\b[^;]*?\bheader\.(?:i=[^;\s@]*@|i=@|d=)([a-z0-9.-]+)/gi)) {
    if (domainMatches(m[1], mimeDomain)) return true;
  }

  // 3. SPF pass when SMTP envelope domain aligns with MIME From domain
  if (/\bspf=pass\b/i.test(auth) && envDomain && domainMatches(envDomain, mimeDomain)) {
    return true;
  }

  return false;
}

export async function ingestRawMimeEmail(params: {
  db: D1Database;
  env: Env;
  rawBuffer: ArrayBuffer | Uint8Array;
  envelopeFrom?: string;
  envelopeTo?: string;
  trustedAuthResults?: string;
  isExternalSmtp?: boolean;
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<IngestOutcome> {
  const { db, env, rawBuffer, envelopeFrom, envelopeTo, trustedAuthResults, waitUntil } = params;
  await ensureSchema(db);
  const settings = await getSettings(db, env);

  const mime = await new PostalMime().parse(rawBuffer);
  const subject = mime.subject || '';
  const mimeFrom = extractPureEmail(mime.from?.address || '');
  const envFrom = extractPureEmail(envelopeFrom || '');
  const fromAddr = mimeFrom || envFrom;
  const toAddr =
    extractPureEmail(envelopeTo) ||
    (Array.isArray(mime.to) && mime.to[0]?.address ? extractPureEmail(mime.to[0].address) : '');

  const html = mime.html || '';
  const text = mime.text?.trim() ? mime.text : htmlToCleanText(html);

  const headers = mime.headers || [];
  const msgIdHeader = headers.find((h) => h.key.toLowerCase() === 'message-id')?.value || '';
  const mimeAuthHeader =
    headers.find((h) => h.key.toLowerCase() === 'authentication-results')?.value || '';
  const externalSmtp = Boolean(params.isExternalSmtp || envelopeFrom !== undefined);
  // For external SMTP deliveries via Cloudflare Email Routing (including MAIL FROM:<>),
  // ONLY trust the outermost edge-supplied Authentication-Results header — never fall back to MIME headers.
  const authHeader = externalSmtp
    ? extractOutermostAuthResults(trustedAuthResults)
    : typeof trustedAuthResults === 'string' && trustedAuthResults.trim()
      ? extractOutermostAuthResults(trustedAuthResults)
      : typeof mimeAuthHeader === 'string'
        ? extractOutermostAuthResults(mimeAuthHeader)
        : '';

  const nowIso = new Date().toISOString();
  const externalEventId =
    (typeof msgIdHeader === 'string' && msgIdHeader.trim()) ||
    `mime:${(await sha256Hex(`${fromAddr}:${subject}:${text.slice(0, 300)}`)).slice(0, 32)}`;

  // 1. Anti-spoofing & domain alignment verification
  const explicitFail =
    typeof authHeader === 'string' &&
    (/\bdmarc=fail\b/i.test(authHeader) ||
      (/dkim=fail/i.test(authHeader) && /spf=fail/i.test(authHeader)));

  const mimeDomain = extractEmailDomain(fromAddr);
  const envDomain = extractEmailDomain(envFrom);
  const unalignedExternalSmtp =
    externalSmtp &&
    (!authHeader || !fromAddr || !isMimeSenderAligned(mimeDomain, envDomain, authHeader));

  if (explicitFail || unalignedExternalSmtp) {
    const reason = explicitFail
      ? 'Xác thực email thất bại (SPF/DKIM/DMARC fail)'
      : `Tên miền người gửi (${fromAddr || 'rỗng'}) không khớp xác thực SPF/DKIM/DMARC`;
    const messageId = typeof msgIdHeader === 'string' ? msgIdHeader : null;
    await saveInboundEmailSnapshot(db, {
      externalEventId,
      status: 'rejected_spoof',
      sender: fromAddr || envFrom || null,
      recipient: toAddr || null,
      subject,
      preview: text.slice(0, 300),
      payload: buildStoredMailPayload({
        from: fromAddr || envFrom,
        to: toAddr,
        subject,
        text,
        messageId,
      }),
      errorMessage: reason,
      nowIso,
    });
    return {
      status: 'rejected_spoof',
      message: `Từ chối email giả mạo: ${reason}`,
      duplicate: false,
    };
  }

  // 2. Gmail / Email Forwarding confirmation detection
  const confirmation = extractForwardConfirmation(fromAddr, subject, text);
  if (confirmation.isConfirmation) {
    const payloadJson = buildStoredMailPayload({
      from: fromAddr,
      to: toAddr,
      subject,
      text,
      messageId: typeof msgIdHeader === 'string' ? msgIdHeader : null,
      extra: {
        confirmationCode: confirmation.confirmationCode,
        confirmationLink: confirmation.confirmationLink,
        requestedBy: confirmation.requestedBy,
        body: text.slice(0, 2000),
      },
    });
    const ins = await db
      .prepare(
        `INSERT INTO inbound_events (
          channel, external_event_id, status, sender, recipient, subject, preview, payload_json, received_at, processed_at
        ) VALUES ('email', ?, 'forward_confirmation', ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(channel, external_event_id) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .bind(
        externalEventId,
        fromAddr,
        toAddr,
        subject,
        `Mã xác nhận: ${confirmation.confirmationCode || 'Xem link trong chi tiết'}`,
        payloadJson,
        nowIso,
        nowIso,
      )
      .run();
    return {
      status: 'forward_confirmation',
      message: 'Đã lưu email xác nhận chuyển tiếp Gmail',
      duplicate: false,
      event_id: Number(ins.meta.last_row_id),
    };
  }

  // 3. Optional strict sender whitelist (rejects empty or non-whitelisted sender)
  if (
    settings.strict_email_whitelist &&
    (!fromAddr || !settings.allowed_email_senders.some((s) => s.toLowerCase() === fromAddr))
  ) {
    await saveInboundEmailSnapshot(db, {
      externalEventId,
      status: 'skipped',
      sender: fromAddr || null,
      recipient: toAddr || null,
      subject,
      preview: text.slice(0, 300),
      payload: buildStoredMailPayload({
        from: fromAddr,
        to: toAddr,
        subject,
        text,
        messageId: typeof msgIdHeader === 'string' ? msgIdHeader : null,
      }),
      errorMessage: 'Người gửi không nằm trong danh sách cho phép',
      nowIso,
    });
    return {
      status: 'skipped',
      message: `Người gửi ${fromAddr || '(rỗng)'} không nằm trong whitelist`,
      duplicate: false,
    };
  }

  // 4. Check Universal Parser custom rules first, then fallback to built-in VN bank parser + Workers AI
  const effectivePrefixes = await resolveMergedOrderPrefixes(db, settings);
  const uniOverride = await tryUniversalRulesOverride({
    db,
    payload: {
      from: fromAddr,
      to: toAddr,
      subject,
      text,
      html,
      message_id: typeof msgIdHeader === 'string' ? msgIdHeader : undefined,
    },
    source: 'email',
    sender: fromAddr,
    customPrefixes: effectivePrefixes,
  });

  let parsed: ParsedTransactionResult;
  if (uniOverride?.stop && uniOverride.parsed) {
    parsed = uniOverride.parsed;
  } else {
    const regexParsed = parseBankEmail({
      from: fromAddr,
      subject,
      text,
      html,
      customPrefixes: effectivePrefixes,
    });
    parsed = await maybeRefineWithAi({
      env,
      settings,
      sender: fromAddr,
      subject,
      text,
      parsed: regexParsed,
      customPrefixes: effectivePrefixes,
    });
    if ((!parsed.is_transaction || parsed.amount <= 0) && uniOverride?.validationErrorFallback) {
      parsed = {
        ...parsed,
        raw_fields: { ...parsed.raw_fields, _validation_error: uniOverride.validationErrorFallback },
      };
    }
  }

  return commitParsedTransaction({
    db,
    env,
    channel: 'email',
    externalEventId,
    sender: fromAddr,
    recipient: toAddr,
    subject,
    preview: inboundPreview(subject, parsed.description || text.slice(0, 240)),
    rawData: buildStoredMailPayload({
      from: fromAddr,
      to: toAddr,
      subject,
      text,
      messageId: typeof msgIdHeader === 'string' ? msgIdHeader : null,
    }),
    parsed,
    settings,
    waitUntil,
  });
}

export async function ingestJsonEmail(params: {
  db: D1Database;
  env: Env;
  body: {
    from?: string;
    to?: string;
    subject?: string;
    text?: string;
    html?: string;
    message_id?: string;
  };
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<IngestOutcome> {
  const { db, env, body, waitUntil } = params;
  await ensureSchema(db);
  const settings = await getSettings(db, env);
  const fromAddr = extractPureEmail(body.from || '');
  const toAddr = extractPureEmail(body.to || '');
  const subject = body.subject || '';
  const html = body.html || '';
  const text = body.text?.trim() ? body.text : htmlToCleanText(html);

  const confirmation = extractForwardConfirmation(fromAddr, subject, text);
  if (confirmation.isConfirmation) {
    const nowIso = new Date().toISOString();
    const key = body.message_id || `confirm:${(await sha256Hex(`${fromAddr}:${subject}:${text}`)).slice(0, 24)}`;
    const payloadJson = buildStoredMailPayload({
      from: fromAddr,
      to: toAddr,
      subject,
      text,
      messageId: body.message_id || null,
      extra: {
        confirmationCode: confirmation.confirmationCode,
        confirmationLink: confirmation.confirmationLink,
        requestedBy: confirmation.requestedBy,
        body: text.slice(0, 2000),
      },
    });
    const ins = await db
      .prepare(
        `INSERT INTO inbound_events (
          channel, external_event_id, status, sender, recipient, subject, preview, payload_json, received_at, processed_at
        ) VALUES ('email', ?, 'forward_confirmation', ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(channel, external_event_id) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .bind(key, fromAddr, toAddr, subject, `Mã xác nhận: ${confirmation.confirmationCode || ''}`, payloadJson, nowIso, nowIso)
      .run();
    return {
      status: 'forward_confirmation',
      message: 'Đã lưu email xác nhận chuyển tiếp',
      duplicate: false,
      event_id: Number(ins.meta.last_row_id),
    };
  }

  if (
    settings.strict_email_whitelist &&
    (!fromAddr || !settings.allowed_email_senders.some((s) => s.toLowerCase() === fromAddr))
  ) {
    const nowIso = new Date().toISOString();
    const key =
      body.message_id || `skip:${(await sha256Hex(`${fromAddr}:${subject}:${text.slice(0, 500)}`)).slice(0, 24)}`;
    await saveInboundEmailSnapshot(db, {
      externalEventId: key,
      status: 'skipped',
      sender: fromAddr || null,
      recipient: toAddr || null,
      subject,
      preview: text.slice(0, 300),
      payload: buildStoredMailPayload({
        from: fromAddr,
        to: toAddr,
        subject,
        text,
        messageId: body.message_id || null,
      }),
      errorMessage: 'Người gửi không nằm trong danh sách cho phép',
      nowIso,
    });
    return {
      status: 'skipped',
      message: `Người gửi ${fromAddr || '(rỗng)'} không nằm trong whitelist`,
      duplicate: false,
    };
  }

  const effectivePrefixes = await resolveMergedOrderPrefixes(db, settings);
  const uniOverride = await tryUniversalRulesOverride({
    db,
    payload: body,
    source: 'email',
    sender: fromAddr,
    customPrefixes: effectivePrefixes,
  });

  let parsed: ParsedTransactionResult;
  if (uniOverride?.stop && uniOverride.parsed) {
    parsed = uniOverride.parsed;
  } else {
    const regexParsed = parseBankEmail({
      from: fromAddr,
      subject,
      text,
      html,
      customPrefixes: effectivePrefixes,
    });
    parsed = await maybeRefineWithAi({
      env,
      settings,
      sender: fromAddr,
      subject,
      text,
      parsed: regexParsed,
      customPrefixes: effectivePrefixes,
    });
    if ((!parsed.is_transaction || parsed.amount <= 0) && uniOverride?.validationErrorFallback) {
      parsed = {
        ...parsed,
        raw_fields: { ...parsed.raw_fields, _validation_error: uniOverride.validationErrorFallback },
      };
    }
  }

  return commitParsedTransaction({
    db,
    env,
    channel: 'email',
    externalEventId: body.message_id || '',
    sender: fromAddr,
    recipient: toAddr,
    subject,
    preview: inboundPreview(subject, parsed.description || text.slice(0, 240)),
    rawData: buildStoredMailPayload({
      from: fromAddr,
      to: toAddr,
      subject,
      text,
      messageId: body.message_id || null,
    }),
    parsed,
    settings,
    waitUntil,
  });
}

const MACRO_PLACEHOLDER_RE = /^\s*(?:\[(?:not_[a-z0-9_]+|sms_[a-z0-9_]+)\]|\{(?:not_[a-z0-9_]+|sms_[a-z0-9_]+)\})\s*$/i;

function cleanMacroField(raw: string | undefined | null): string {
  const trimmed = (raw || '').trim();
  if (!trimmed || MACRO_PLACEHOLDER_RE.test(trimmed)) return '';
  return trimmed;
}

export function parseMacroDroidTextEnvelope(raw: string): Record<string, unknown> | null {
  if (!raw || !raw.trim()) return null;
  const nfc = raw.normalize('NFC');

  const notifMatch = nfc.match(
    /^APP:[ \t]*(.*)\r?\nTITLE:[ \t]*(.*)\r?\nBIG:[ \t]*([\s\S]*?)\r?\nTEXT:[ \t]*([\s\S]*)$/i,
  );
  if (notifMatch) {
    const app = cleanMacroField(notifMatch[1]);
    const title = cleanMacroField(notifMatch[2]);
    const big = cleanMacroField(notifMatch[3]);
    const text = cleanMacroField(notifMatch[4]);
    const chosenBody = big && big.length >= text.length ? big : text || big;
    const message =
      title && chosenBody && !chosenBody.toLowerCase().startsWith(title.toLowerCase())
        ? `${title}\n${chosenBody}`
        : chosenBody || title;
    if (!message) return null;
    return {
      sender: app || title || 'MacroDroid',
      title: title || app || 'MacroDroid',
      message,
    };
  }

  const smsMatch = nfc.match(/^SMS_FROM:[ \t]*(.*)\r?\nSMS_BODY:[ \t]*([\s\S]*)$/i);
  if (smsMatch) {
    const sender = cleanMacroField(smsMatch[1]) || 'MacroDroid SMS';
    const message = cleanMacroField(smsMatch[2]);
    if (!message) return null;
    return {
      sender,
      message,
    };
  }

  return null;
}

export function unwrapNestedNotificationJson(body: Record<string, unknown>): Record<string, unknown> {
  if (
    body.transaction ||
    body.transferAmount !== undefined ||
    body.gateway !== undefined ||
    body.amount !== undefined
  ) {
    return body;
  }

  const bigCandidate = cleanMacroField(
    typeof body.not_text_big === 'string'
      ? body.not_text_big
      : typeof body.big_text === 'string'
        ? body.big_text
        : '',
  );
  const rawField = body.message ?? body.text ?? body.body ?? body.content ?? body.description;

  if (typeof rawField === 'string') {
    const envelope = parseMacroDroidTextEnvelope(rawField);
    if (envelope) {
      const merged: Record<string, unknown> = { ...body, ...envelope };
      if (
        body.title &&
        String(body.title).trim() !== 'Kiểm tra trực tiếp' &&
        !envelope.title &&
        !envelope.sender
      ) {
        merged.title = body.title;
      }
      return merged;
    }

    const trimmed = rawField.trim();
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      let inner: unknown = null;
      try {
        inner = JSON.parse(trimmed);
      } catch {
        try {
          inner = JSON.parse(trimmed.replace(/\r?\n/g, '\\n'));
        } catch {
          inner = null;
        }
      }
      if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
        const innerObj = inner as Record<string, unknown>;
        const hasInnerMsg = ['message', 'text', 'body', 'content', 'description'].some(
          (k) => typeof innerObj[k] === 'string' && String(innerObj[k]).trim().length > 0,
        );
        if (hasInnerMsg) {
          const merged: Record<string, unknown> = { ...body, ...innerObj };
          if (
            body.title &&
            String(body.title).trim() !== 'Kiểm tra trực tiếp' &&
            !innerObj.title &&
            !innerObj.sender
          ) {
            merged.title = body.title;
          }
          return merged;
        }
      }
    }
  }

  const cleanedPrimary = typeof rawField === 'string' ? cleanMacroField(rawField) : '';
  if (bigCandidate && bigCandidate.length >= cleanedPrimary.length) {
    const titleHint = cleanMacroField(
      typeof body.title === 'string'
        ? body.title
        : typeof body.not_title === 'string'
          ? body.not_title
          : '',
    );
    return {
      ...body,
      message:
        titleHint && !bigCandidate.toLowerCase().startsWith(titleHint.toLowerCase())
          ? `${titleHint}\n${bigCandidate}`
          : bigCandidate,
    };
  }

  return body;
}

export function parseWebhookPayload(
  rawInputBody: Record<string, unknown>,
  orderPrefixes: string[],
): {
  parsed: ParsedTransactionResult;
  eventKey: string;
  sender: string;
  recipient: string | null;
  subject: string | null;
  preview: string;
} {
  const body = unwrapNestedNotificationJson(rawInputBody);
  // Shape A: Nested transaction JSON format { event, transaction: {...}, email?: {...} }
  if (body.transaction && typeof body.transaction === 'object') {
    const t = body.transaction as Record<string, unknown>;
    const em = (body.email && typeof body.email === 'object' ? body.email : {}) as Record<string, unknown>;
    const rawBank = String(t.bank || 'OTHER');
    const bankInfo = findBank(rawBank);
    const rawNum = Number(t.amount || 0);
    const amount = Number.isFinite(rawNum) ? Math.abs(rawNum) : 0;
    const desc = t.description ? String(t.description) : '';
    const direction =
      String(t.direction || '').toUpperCase() === 'OUT' || rawNum < 0 ? 'debit' : 'credit';
    const orderId = extractOrderId(desc, orderPrefixes);
    const ownerAccRaw =
      direction === 'debit'
        ? t.sender_account || t.account_number || t.receiver_account
        : t.receiver_account || t.account_number;
    const rawBalance = t.balance_after !== null && t.balance_after !== undefined ? Number(t.balance_after) : null;

    const parsed: ParsedTransactionResult = {
      is_transaction: Boolean(t.is_transaction !== false && amount > 0),
      bank_code: bankInfo?.code || rawBank.toUpperCase(),
      bank_name: bankInfo?.shortName || rawBank,
      amount,
      transaction_type: direction,
      order_id: orderId,
      reference_code: t.transaction_id ? String(t.transaction_id) : null,
      account_number: ownerAccRaw
        ? normalizeAccountNumber(String(ownerAccRaw).replace(/\s*[-–].*$/, '')) || null
        : null,
      sender_name: t.sender_name ? String(t.sender_name) : null,
      sender_account: t.sender_account ? String(t.sender_account) : null,
      sender_bank: t.sender_bank ? String(t.sender_bank) : null,
      transaction_date: t.transaction_time ? String(t.transaction_time) : null,
      balance_after: rawBalance !== null && Number.isFinite(rawBalance) ? rawBalance : null,
      description: desc || null,
      raw_fields: {},
    };

    const signChar = direction === 'debit' ? '-' : '+';
    return {
      parsed,
      eventKey: String(em.message_id || t.transaction_id || body.event_id || ''),
      sender: String(em.from || parsed.bank_name),
      recipient: em.to ? String(em.to) : null,
      subject: em.subject ? String(em.subject) : null,
      preview: desc || `${parsed.bank_code} ${signChar}${amount}`,
    };
  }

  // Shape B: SePay / Casso 12-field JSON { gateway, transferAmount, transferType: 'in' | 'out', content, code, accountNumber, referenceCode, ... }
  if (body.transferAmount !== undefined || body.gateway !== undefined) {
    const rawGateway = String(body.gateway || 'OTHER');
    const bankInfo = findBank(rawGateway);
    const rawAmt = Number(body.transferAmount || 0);
    const amount = Number.isFinite(rawAmt) ? Math.abs(rawAmt) : 0;
    const desc = String(body.content || body.description || '');
    const rawTransferType = String(body.transferType || '').toLowerCase();
    const transferType =
      rawTransferType === 'out' || rawTransferType === 'debit' || rawAmt < 0 ? 'debit' : 'credit';
    const explicitCode = body.code ? String(body.code).trim() : null;
    const orderId = explicitCode || extractOrderId(desc, orderPrefixes);
    const rawAcc = body.accumulated ? Number(body.accumulated) : null;

    const parsed: ParsedTransactionResult = {
      is_transaction: amount > 0,
      bank_code: bankInfo?.code || rawGateway.toUpperCase(),
      bank_name: bankInfo?.shortName || rawGateway,
      amount,
      transaction_type: transferType,
      order_id: orderId,
      reference_code: body.referenceCode ? String(body.referenceCode) : body.id ? String(body.id) : null,
      account_number: body.accountNumber ? normalizeAccountNumber(String(body.accountNumber)) || null : null,
      sender_name: null,
      sender_account: null,
      sender_bank: null,
      transaction_date: body.transactionDate ? String(body.transactionDate).replace(' ', 'T') + '+07:00' : null,
      balance_after: rawAcc !== null && Number.isFinite(rawAcc) ? rawAcc : null,
      description: desc || null,
      raw_fields: {},
    };

    const eventKey = body.id
      ? `sepay:${body.id}`
      : body.referenceCode
        ? `ref:${body.referenceCode}`
        : '';

    return {
      parsed,
      eventKey,
      sender: parsed.bank_name,
      recipient: null,
      subject: null,
      preview: desc || `${parsed.bank_code} ${transferType === 'debit' ? '-' : '+'}${amount}`,
    };
  }

  // Shape C: Direct structured JSON OR Notification/SMS/Shortcut text { sender/title/appName, message/text/body/content, amount?, bank?, ... }
  const freeText = String(
    body.message || body.text || body.body || body.content || body.description || '',
  );
  const rawTitleHint = String(body.title || body.subject || '').trim();
  const isGenericIosTitle = /^(?:i\s*phone|ios(?:\s+shortcut)?|ph[ií]m\s+t[aắ]t|shortcuts?)$/i.test(rawTitleHint);
  const titleHint = isGenericIosTitle ? '' : rawTitleHint;
  const sender = String(
    body.sender ||
      body.appName ||
      body.app_name ||
      body.bank ||
      body.bank_code ||
      body.bank_name ||
      body.from ||
      titleHint ||
      (isGenericIosTitle ? 'iOS Shortcut' : 'Webhook'),
  );

  if (body.amount !== undefined && Number(body.amount) !== 0 && Number.isFinite(Number(body.amount))) {
    const bankInfo = findBank(String(body.bank_code || body.bank || body.bank_name || sender));
    const rawAmt = Number(body.amount);
    const amount = Math.abs(rawAmt);
    const rawDir = String(body.transaction_type || body.direction || body.type || '').toLowerCase();
    const txType =
      rawDir === 'debit' || rawDir === 'out' || rawAmt < 0 ? 'debit' : 'credit';
    const orderId =
      (body.order_id ? String(body.order_id).trim() : null) ||
      extractOrderId(freeText, orderPrefixes);
    const rawBal = body.balance_after !== undefined ? Number(body.balance_after) : null;

    const parsed: ParsedTransactionResult = {
      is_transaction: true,
      bank_code: bankInfo?.code || String(body.bank_code || body.bank || 'OTHER').toUpperCase(),
      bank_name: bankInfo?.shortName || String(body.bank_name || body.bank || sender),
      amount,
      transaction_type: txType,
      order_id: orderId,
      reference_code: body.reference_code
        ? String(body.reference_code)
        : body.transaction_id
          ? String(body.transaction_id)
          : null,
      account_number: body.account_number ? normalizeAccountNumber(String(body.account_number)) || null : null,
      sender_name: body.sender_name ? String(body.sender_name) : null,
      sender_account: null,
      sender_bank: null,
      transaction_date: body.occurred_at || body.transaction_date ? String(body.occurred_at || body.transaction_date) : null,
      balance_after: rawBal !== null && Number.isFinite(rawBal) ? rawBal : null,
      description: freeText || null,
      raw_fields: {},
    };

    return {
      parsed,
      eventKey: String(body.event_id || body.reference_code || body.transaction_id || ''),
      sender,
      recipient: null,
      subject: titleHint || null,
      preview: freeText || `${parsed.bank_code} ${txType === 'debit' ? '-' : '+'}${amount}`,
    };
  }

  const segments = splitNotificationBatch(freeText);
  const firstSegment = segments[0] ?? freeText;
  const parsed = parseBankNotification({
    sender,
    subject: titleHint,
    text: firstSegment,
    customPrefixes: orderPrefixes,
  });

  return {
    parsed,
    eventKey: String(body.event_id || ''),
    sender,
    recipient: null,
    subject: titleHint || null,
    preview: firstSegment.slice(0, 300),
  };
}

export async function ingestWebhookJson(params: {
  db: D1Database;
  env: Env;
  rawBody: string;
  body: Record<string, unknown>;
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<IngestOutcome> {
  const { db, env, rawBody, waitUntil } = params;
  const body = unwrapNestedNotificationJson(params.body);
  await ensureSchema(db);
  const settings = await getSettings(db, env);

  // Check if free-text notification payload contains multiple concatenated notifications (e.g. iPhone Notification Center batch)
  const isFreeTextNotification =
    !body.transaction &&
    body.transferAmount === undefined &&
    body.gateway === undefined &&
    body.amount === undefined;

  if (isFreeTextNotification) {
    const freeText = String(
      body.message || body.text || body.body || body.content || body.description || '',
    );
    const segments = splitNotificationBatch(freeText);
    if (segments.length > 1) {
      const rawTitleHint = String(body.title || body.subject || '').trim();
      const isGenericIosTitle = /^(?:i\s*phone|ios(?:\s+shortcut)?|ph[ií]m\s+t[aắ]t|shortcuts?)$/i.test(rawTitleHint);
      const titleHint = isGenericIosTitle ? '' : rawTitleHint;
      const sender = String(
        body.sender ||
          body.appName ||
          body.app_name ||
          body.bank ||
          body.bank_code ||
          body.bank_name ||
          body.from ||
          titleHint ||
          (isGenericIosTitle ? 'iOS Shortcut' : 'Webhook'),
      );
      const baseEventId = body.event_id ? String(body.event_id).trim() : '';
      const outcomes: IngestOutcome[] = [];

      const batchSource =
        typeof body.source === 'string' && body.source.trim()
          ? body.source
          : isGenericIosTitle
            ? 'ios_shortcut'
            : 'webhook';
      const batchOwnerId =
        typeof body.owner_id === 'string'
          ? body.owner_id
          : typeof body.owner === 'string'
            ? body.owner
            : undefined;
      const effectivePrefixes = await resolveMergedOrderPrefixes(db, settings);
      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        const segUni = await tryUniversalRulesOverride({
          db,
          payload: { ...body, message: seg, text: seg },
          source: batchSource,
          sender,
          ownerId: batchOwnerId,
          customPrefixes: effectivePrefixes,
        });
        let segParsed: ParsedTransactionResult;
        if (segUni?.stop && segUni.parsed) {
          segParsed = segUni.parsed;
        } else {
          const segRegexParsed = parseBankNotification({
            sender,
            subject: titleHint,
            text: seg,
            customPrefixes: effectivePrefixes,
          });
          segParsed = await maybeRefineWithAi({
            env,
            settings,
            sender,
            subject: titleHint,
            text: seg,
            parsed: segRegexParsed,
            customPrefixes: effectivePrefixes,
          });
          if ((!segParsed.is_transaction || segParsed.amount <= 0) && segUni?.validationErrorFallback) {
            segParsed = {
              ...segParsed,
              raw_fields: { ...segParsed.raw_fields, _validation_error: segUni.validationErrorFallback },
            };
          }
        }
        const itemOutcome = await commitParsedTransaction({
          db,
          env,
          channel: 'webhook',
          externalEventId: baseEventId ? `${baseEventId}:${i}` : '',
          sender: segParsed.bank_code !== 'OTHER' ? segParsed.bank_name : sender,
          recipient: null,
          subject: titleHint || null,
          preview: seg.slice(0, 300),
          rawData: seg,
          parsed: segParsed,
          settings,
          waitUntil,
        });
        outcomes.push(itemOutcome);
      }

      const processedCount = outcomes.filter((o) => o.status === 'processed').length;
      const duplicateCount = outcomes.filter((o) => o.status === 'duplicate').length;
      const primary =
        outcomes.find((o) => o.status === 'processed') ||
        outcomes.find((o) => o.status === 'duplicate') ||
        outcomes[0];

      return {
        status: processedCount > 0 ? 'processed' : duplicateCount > 0 ? 'duplicate' : 'skipped',
        message: `Đã xử lý cụm ${outcomes.length} thông báo (${processedCount} mới, ${duplicateCount} trùng lặp)`,
        duplicate: processedCount === 0 && duplicateCount > 0,
        event_id: primary?.event_id,
        transaction: primary?.transaction || null,
        parsed: primary?.parsed,
        batch_count: outcomes.length,
        processed_count: processedCount,
        duplicate_count: duplicateCount,
        results: outcomes,
      };
    }
  }

  const effectivePrefixes = await resolveMergedOrderPrefixes(db, settings);
  const uniOverride = await tryUniversalRulesOverride({
    db,
    payload: body,
    source: typeof body.source === 'string' && body.source.trim() ? body.source : 'webhook',
    sender: typeof body.sender === 'string' ? body.sender : typeof body.from === 'string' ? body.from : '',
    ownerId:
      typeof body.owner_id === 'string'
        ? body.owner_id
        : typeof body.owner === 'string'
          ? body.owner
          : undefined,
    customPrefixes: effectivePrefixes,
  });

  const { parsed: initialParsed, eventKey, sender, recipient, subject, preview } = parseWebhookPayload(
    body,
    effectivePrefixes,
  );
  let parsed: ParsedTransactionResult;
  if (uniOverride?.stop && uniOverride.parsed) {
    parsed = uniOverride.parsed;
  } else {
    parsed = isFreeTextNotification
      ? await maybeRefineWithAi({
          env,
          settings,
          sender,
          subject: subject || '',
          text: String(body.message || body.text || body.body || body.content || body.description || ''),
          parsed: initialParsed,
          customPrefixes: effectivePrefixes,
        })
      : initialParsed;
    if ((!parsed.is_transaction || parsed.amount <= 0) && uniOverride?.validationErrorFallback) {
      parsed = {
        ...parsed,
        raw_fields: { ...parsed.raw_fields, _validation_error: uniOverride.validationErrorFallback },
      };
    }
  }

  const singleOutcome = await commitParsedTransaction({
    db,
    env,
    channel: 'webhook',
    externalEventId: eventKey,
    sender,
    recipient,
    subject,
    preview,
    rawData: rawBody,
    parsed,
    settings,
    waitUntil,
  });

  return {
    ...singleOutcome,
    batch_count: 1,
    processed_count: singleOutcome.status === 'processed' ? 1 : 0,
    duplicate_count: singleOutcome.status === 'duplicate' ? 1 : 0,
  };
}

/** Try owner-scoped custom Universal Parser rules before built-in bank parsers. */
export async function tryUniversalRulesOverride(params: {
  db: D1Database;
  payload: unknown;
  source: string;
  sender?: string;
  ownerId?: string;
  customPrefixes: string[];
}): Promise<{
  parsed?: ParsedTransactionResult;
  validationErrorFallback?: string;
  stop: boolean;
} | null> {
  const cfg = await getUniversalParserConfig(params.db);
  const targetOwner = sanitizeOwnerId(params.ownerId);
  const hasEnabled = cfg.rules.some((r) => r.enabled && sanitizeOwnerId(r.owner_id) === targetOwner);
  if (!hasEnabled) return null;

  const extractOrder = (desc: string | null) => extractOrderId(desc, params.customPrefixes);
  const res = runUniversalParserEngine({
    payload: params.payload,
    source: params.source,
    sender: params.sender,
    ownerId: targetOwner,
    config: cfg,
    extractOrderFn: extractOrder,
  });

  if (res.matched && !res.used_builtin_fallback && res.validation.valid) {
    return {
      parsed: universalToLegacyParsed(res, extractOrder),
      stop: true,
    };
  }

  const failedTrace = res.rule_traces.find((t) => t.matched && !t.valid);
  const errMsg = failedTrace
    ? failedTrace.validation_errors.join('; ') || 'Dữ liệu trích xuất không hợp lệ'
    : '';
  if (!cfg.builtin_fallback_enabled) {
    const legacy = universalToLegacyParsed(res, extractOrder);
    const skipReason =
      errMsg ||
      res.rule_traces.find((t) => t.skipped_reason)?.skipped_reason ||
      'Không khớp quy tắc Universal Parser (đã tắt fallback mặc định)';
    return {
      parsed: {
        ...legacy,
        is_transaction: false,
        amount: 0,
        raw_fields: { ...legacy.raw_fields, _validation_error: skipReason },
      },
      stop: true,
    };
  }
  if (failedTrace) {
    return { validationErrorFallback: errMsg, stop: false };
  }
  return null;
}

/**
 * Runs Stages 1-4 of the notification pipeline (Preprocessing -> Regex Engine -> Workers AI Fallback -> Validate + Deduplicate Preview)
 * without writing to D1, returning full diagnostics and AI prompts for UI / MCP / Ingest.
 */
export async function evaluateNotificationPipeline(params: {
  db: D1Database;
  env: Env;
  payload: unknown;
  source?: string | null;
  sender?: string | null;
  subject?: string | null;
  ownerId?: string | null;
  draftRule?: UniversalParserRule | null;
  aiMode?: AiTestMode;
  settings?: AppSettings;
  config?: UniversalParserConfig;
  overridePrefixes?: string[];
}): Promise<{
  envelope: ReturnType<typeof adaptInputSource>;
  engine: UniversalParserEngineResult;
  regexParsed: ParsedTransactionResult;
  finalParsed: ParsedTransactionResult;
  finalNormalized: UniversalParsedTransaction;
  stages: NotificationPipelineStages;
  aiPrompts: {
    classifier_system: string;
    classifier_user: string;
    rule_generator: string;
  };
  aiMeta: {
    usedAi: boolean;
    providerUsed: 'openai_compatible' | 'workers_ai' | 'workers_ai_fallback' | 'none';
    modelUsed: string;
    aiReason?: string;
    aiError?: string;
  };
}> {
  await ensureSchema(params.db);
  const settings = params.settings ?? (await getSettings(params.db, params.env));
  const effectivePrefixes = params.overridePrefixes ?? (await resolveMergedOrderPrefixes(params.db, settings));
  const cfg = params.config ?? (await getUniversalParserConfig(params.db));
  const envelope = adaptInputSource(params.payload, params.source, params.sender);
  const effectiveSubject = (params.subject || envelope.subject || '').trim();
  const effectiveSender = (params.sender || envelope.sender || 'Unknown').trim();
  const extractOrder = (desc: string | null) => extractOrderId(desc, effectivePrefixes);

  const engine = runUniversalParserEngine({
    payload: params.payload,
    source: envelope.source,
    sender: effectiveSender,
    ownerId: params.ownerId,
    config: cfg,
    draftRule: params.draftRule,
    extractOrderFn: extractOrder,
    builtinFallback: (envInput) =>
      parseBankEmail({
        from: envInput.sender,
        subject: effectiveSubject || envInput.subject,
        text: envInput.normalizedText,
        html: envInput.html,
        customPrefixes: effectivePrefixes,
      }),
  });

  const regexParsed = universalToLegacyParsed(engine, extractOrder);
  const customRuleMatchedValid = Boolean(engine.matched && !engine.used_builtin_fallback && engine.validation.valid);

  const failedTrace = engine.rule_traces.find((t) => t.matched && !t.valid);
  const engineValidationErrors = [
    ...engine.validation.missing_fields.map((f) => `Thiếu ${f}`),
    ...engine.validation.invalid_fields.map((f) => `Không hợp lệ ${f}`),
    ...engine.validation.warnings,
    ...(failedTrace ? failedTrace.validation_errors : []),
  ].filter(Boolean);

  const aiMode: AiTestMode = params.aiMode ?? 'auto';
  const classifierPrompts = buildAiClassifierPrompts({
    sender: effectiveSender,
    subject: effectiveSubject,
    text: envelope.normalizedText,
  });
  const ruleGenPrompt = buildAiRuleGeneratorPrompt({
    sampleText: envelope.normalizedText,
    source: envelope.source,
    sender: effectiveSender,
  });

  const aiBound = Boolean(params.env.AI);
  const aiRuntimeAvailable = isAiRuntimeAvailable(params.env, settings);
  const shouldInvoke =
    !customRuleMatchedValid && shouldInvokeAiFallback(regexParsed, effectiveSubject, envelope.normalizedText);
  const allowAutoFallback = cfg.builtin_fallback_enabled && !params.draftRule;
  const shouldRunAi =
    aiMode === 'force' || (aiMode === 'auto' && settings.ai_fallback_enabled && allowAutoFallback && shouldInvoke);

  let finalParsed = regexParsed;
  let finalNormalized: UniversalParsedTransaction = engine.normalized;
  let usedAi = false;
  let providerUsed: 'openai_compatible' | 'workers_ai' | 'workers_ai_fallback' | 'none' = 'none';
  let modelUsed =
    settings.ai_provider === 'openai_compatible' && settings.ai_custom_text_model?.trim()
      ? settings.ai_custom_text_model.trim()
      : settings.ai_model;
  let aiReason: string | undefined;
  let aiError: string | undefined;
  let latencyMs: number | undefined;
  let endpointUsed: string | undefined;
  let rawAiOutput: string | undefined;
  let aiInvoked = false;

  if (shouldRunAi && aiRuntimeAvailable) {
    aiInvoked = true;
    const aiRes = await classifyWithWorkersAi({
      ai: params.env.AI,
      model: settings.ai_model,
      settings,
      allowLocal: params.env.ALLOW_LOCAL_WEBHOOKS === 'true',
      sender: effectiveSender,
      subject: effectiveSubject,
      text: envelope.normalizedText,
      customPrefixes: effectivePrefixes,
      fallback: regexParsed,
    });
    usedAi = aiRes.usedAi;
    providerUsed = aiRes.providerUsed;
    modelUsed = aiRes.modelUsed;
    aiReason = aiRes.aiReason;
    aiError = aiRes.aiError;
    latencyMs = aiRes.latencyMs;
    endpointUsed = aiRes.endpointUsed;
    rawAiOutput = aiRes.rawOutput;

    if (aiRes.usedAi) {
      finalParsed = aiRes.result;
      finalNormalized = universalFromLegacyParsed(finalParsed, envelope.source, envelope.rawMessage);
    }
  } else if (shouldRunAi && !aiRuntimeAvailable) {
    aiError = 'Workers AI binding chưa khả dụng ở môi trường hiện tại';
  }

  let validationErrors: string[] = [];
  if (usedAi) {
    if (!finalParsed.is_transaction || finalParsed.amount <= 0) {
      validationErrors = [aiReason || 'Workers AI xác định thông báo không phải biến động số dư hợp lệ'];
    }
  } else {
    if (!engine.validation.valid || finalParsed.amount <= 0) {
      validationErrors = engineValidationErrors.length > 0
        ? engineValidationErrors
        : ['Không trích xuất được số tiền biến động hợp lệ'];
      finalParsed = {
        ...finalParsed,
        is_transaction: false,
        amount: 0,
        raw_fields: {
          ...finalParsed.raw_fields,
          _validation_error: validationErrors.join('; ').slice(0, 400),
        },
      };
    }
  }

  const finalValid = Boolean(finalParsed.is_transaction && finalParsed.amount > 0);
  const channel = sanitizeSourceName(envelope.source);
  const duplicateCheck = await previewDuplicateTransaction({
    db: params.db,
    channel,
    externalEventId: envelope.externalEventId,
    parsed: finalParsed,
  });

  // Sync engine view when AI refined or rejected the transaction
  const effectiveEngine: UniversalParserEngineResult = usedAi
    ? {
        ...engine,
        matched: finalValid,
        normalized: finalNormalized,
        validation: validateUniversalOutput(finalNormalized, null),
        bank_code: finalParsed.bank_code,
        bank_name: finalParsed.bank_name,
        order_id: finalParsed.order_id,
        sender_name: finalParsed.sender_name,
      }
    : engine;

  const stages: NotificationPipelineStages = {
    preprocessing: {
      source: envelope.source,
      sender: effectiveSender,
      subject: effectiveSubject,
      raw_length: envelope.rawMessage.length,
      normalized_text: envelope.normalizedText,
      stripped_ios_noise: envelope.strippedIosNoise,
      batch_segments: splitNotificationBatch(envelope.normalizedText).length,
    },
    regex_engine: {
      matched: engine.matched,
      matched_rule_name: engine.matched_rule?.name ?? null,
      used_builtin_fallback: engine.used_builtin_fallback,
      rule_traces_count: engine.rule_traces.length,
      regex_amount: regexParsed.amount,
      regex_bank_code: regexParsed.bank_code,
      regex_direction: regexParsed.transaction_type,
      regex_reference_code: regexParsed.reference_code,
      regex_order_id: regexParsed.order_id,
    },
    workers_ai: {
      ai_bound: aiBound,
      ai_runtime_available: aiRuntimeAvailable,
      ai_fallback_enabled: settings.ai_fallback_enabled,
      ai_mode: aiMode,
      should_invoke_fallback: shouldInvoke,
      invoked: aiInvoked,
      used_ai: usedAi,
      provider: providerUsed,
      model: modelUsed,
      latency_ms: latencyMs,
      endpoint_used: endpointUsed,
      ai_reason: aiReason,
      ai_error: aiError,
      raw_output: rawAiOutput,
      prompt: classifierPrompts,
    },
    validation_and_dedupe: {
      valid: finalValid,
      errors: validationErrors,
      duplicate_check: duplicateCheck,
    },
  };

  return {
    envelope,
    engine: effectiveEngine,
    regexParsed,
    finalParsed,
    finalNormalized,
    stages,
    aiPrompts: {
      classifier_system: classifierPrompts.system,
      classifier_user: classifierPrompts.user,
      rule_generator: ruleGenPrompt,
    },
    aiMeta: {
      usedAi,
      providerUsed,
      modelUsed,
      aiReason,
      aiError,
    },
  };
}

/** Ingest any notification source via Universal Notification Parser Engine (with AI fallback, dedupe & error log). */
export async function ingestUniversalPayload(params: {
  db: D1Database;
  env: Env;
  rawBody: string;
  payload: unknown;
  source?: string | null;
  sender?: string | null;
  subject?: string | null;
  externalEventId?: string | null;
  ownerId?: string | null;
  draftRule?: UniversalParserRule | null;
  overrideConfig?: UniversalParserConfig | null;
  aiMode?: AiTestMode;
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<IngestOutcome & { universal: UniversalParserEngineResult; stages: NotificationPipelineStages }> {
  await ensureSchema(params.db);
  const settings = await getSettings(params.db, params.env);
  const effectivePrefixes = await resolveMergedOrderPrefixes(params.db, settings);
  const cfg = params.overrideConfig ?? (await getUniversalParserConfig(params.db));

  const evalRes = await evaluateNotificationPipeline({
    db: params.db,
    env: params.env,
    payload: params.payload,
    source: params.source,
    sender: params.sender,
    subject: params.subject,
    ownerId: params.ownerId,
    draftRule: params.draftRule,
    aiMode: params.aiMode ?? 'auto',
    settings,
    config: cfg,
    overridePrefixes: effectivePrefixes,
  });

  const channel = sanitizeSourceName(evalRes.envelope.source);
  const eventKey = (params.externalEventId || '').trim() || evalRes.envelope.externalEventId;
  const outcome = await commitParsedTransaction({
    db: params.db,
    env: params.env,
    channel,
    externalEventId: eventKey,
    sender: evalRes.stages.preprocessing.sender,
    recipient: null,
    subject: evalRes.stages.preprocessing.subject || null,
    preview: inboundPreview(
      evalRes.stages.preprocessing.subject,
      evalRes.finalParsed.description || evalRes.envelope.normalizedText.slice(0, 240),
    ),
    rawData: params.rawBody,
    parsed: evalRes.finalParsed,
    settings,
    waitUntil: params.waitUntil,
  });

  return {
    ...outcome,
    universal: evalRes.engine,
    stages: evalRes.stages,
  };
}
