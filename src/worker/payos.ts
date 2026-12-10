import type { OrderLineItem, ParsedTransactionResult, PaymentLinkRecord } from '../shared/types';
import { normalizeAccountNumber } from '../shared/vietqr';
import { hmacSha256Hex, timingSafeEqualStr } from './crypto';
import { createPaymentLink, ensureSchema } from './db';
import type { Env } from './env';
import { commitParsedTransaction } from './pipeline';

const API = 'https://api-merchant.payos.vn/v2/payment-requests';

// payOS signs sorted key=value pairs, not URL-encoded query parameters.
export function payosSignatureData(data: Record<string, unknown>): string {
  return Object.keys(data).sort().filter((key) => data[key] !== undefined).map((key) => {
    let value = data[key];
    if (Array.isArray(value)) {
      value = JSON.stringify(value.map((item) => Object.fromEntries(
        Object.keys(item).sort().map((k) => [k, item[k]]),
      )));
    }
    if (value === null || value === 'null' || value === 'undefined') value = '';
    return `${key}=${value}`;
  }).join('&');
}


async function validSignature(env: Env, data: Record<string, unknown>, signature: unknown): Promise<boolean> {
  return typeof signature === 'string' && /^[a-f\d]{64}$/i.test(signature) &&
    timingSafeEqualStr(await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY!, payosSignatureData(data)), signature.toLowerCase());
}

async function payosRequest(env: Env, suffix: string, body?: Record<string, unknown>): Promise<Record<string, unknown>> {
  const response = await fetch(`${API}${suffix}`, {
    method: body ? 'POST' : 'GET',
    headers: {
      'Content-Type': 'application/json',
      'x-client-id': env.PAYOS_CLIENT_ID!,
      'x-api-key': env.PAYOS_API_KEY!,
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error('payOS không phản hồi thành công');
  const result = await response.json() as { code?: string; data?: Record<string, unknown>; signature?: string };
  if (result.code !== '00' || !result.data || typeof result.data !== 'object' || Array.isArray(result.data)) {
    throw new Error('payOS từ chối yêu cầu thanh toán');
  }
  if (body && !await validSignature(env, result.data, result.signature)) {
    throw new Error('Chữ ký phản hồi payOS không hợp lệ');
  }
  return result.data;
}

export async function createPayosPaymentLink(env: Env, input: {
  title?: string; order_code?: string; customer_name?: string; expected_amount?: number;
  discount?: number; items?: OrderLineItem[]; bank_code?: string; account_number?: string;
  account_holder?: string; expires_in_minutes?: number | null;
}, origin: string): Promise<{ data: PaymentLinkRecord; payos: Record<string, unknown> }> {
  if (!env.PAYOS_CLIENT_ID || !env.PAYOS_API_KEY || !env.PAYOS_CHECKSUM_KEY) throw new Error('Chưa cấu hình đủ Secrets payOS');
  if (input.expected_amount !== undefined && (!Number.isSafeInteger(input.expected_amount) || input.expected_amount <= 0)) {
    throw new Error('Số tiền payOS phải là số nguyên dương');
  }
  const link = await createPaymentLink(env.DB, {
    ...input, title: String(input.title || ''), bank_code: String(input.bank_code || ''),
    account_number: normalizeAccountNumber(input.account_number), account_holder: String(input.account_holder || ''),
  });
  try {
    if (!Number.isSafeInteger(link.expected_amount) || link.expected_amount <= 0) {
      throw new Error('Số tiền payOS phải là số nguyên dương');
    }
    const signed = {
      amount: link.expected_amount,
      cancelUrl: `${origin}/pay/${link.slug}`,
      description: 'PAY',
      orderCode: link.id,
      returnUrl: `${origin}/pay/${link.slug}`,
    };
    const payos = await payosRequest(env, '', {
      ...signed,
      ...(link.expires_at ? { expiredAt: Math.floor(Date.parse(link.expires_at) / 1000) } : {}),
      signature: await hmacSha256Hex(env.PAYOS_CHECKSUM_KEY!, payosSignatureData(signed)),
    });
    if (payos.orderCode !== link.id || payos.amount !== link.expected_amount || payos.currency !== 'VND' ||
        payos.status !== 'PENDING' || payos.bin !== link.bank_bin ||
        payos.accountNumber !== link.account_number || typeof payos.paymentLinkId !== 'string' || !payos.paymentLinkId ||
        typeof payos.checkoutUrl !== 'string' || new URL(payos.checkoutUrl).protocol !== 'https:') {
      throw new Error('Thông tin link payOS không khớp tài khoản hoặc đơn hàng');
    }
    await env.DB.prepare(`INSERT INTO payos_payment_links
      (local_link_id, order_code, payment_link_id, checkout_url) VALUES (?, ?, ?, ?)`) 
      .bind(link.id, link.id, payos.paymentLinkId, payos.checkoutUrl).run();
    return { data: { ...link, payos_checkout_url: String(payos.checkoutUrl) }, payos };
  } catch (error) {
    await env.DB.prepare('DELETE FROM payment_links WHERE id = ?').bind(link.id).run();
    throw error;
  }
}

export async function ingestPayosWebhook(env: Env, rawBody: string,
  waitUntil?: (promise: Promise<unknown>) => void): Promise<Response> {
  const reply = (body: Record<string, unknown>, status = 200) => {
    if (status >= 400) console.error('[pay-personal] payOS webhook rejected:', status, body.error);
    return Response.json(body, { status });
  };
  const missingSecrets = (['PAYOS_CLIENT_ID', 'PAYOS_API_KEY', 'PAYOS_CHECKSUM_KEY'] as const)
    .filter((name) => !env[name]?.trim());
  if (missingSecrets.length) {
    console.error('[pay-personal] payOS missing runtime secrets:', missingSecrets.join(', '));
    return reply({ error: 'Chưa cấu hình đủ Secrets payOS', missing_secrets: missingSecrets }, 503);
  }
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return reply({ error: 'JSON không hợp lệ' }, 400);
  }
  if (!body || typeof body !== 'object' || !body.data || typeof body.data !== 'object' || Array.isArray(body.data)) {
    return reply({ error: 'Dữ liệu payOS không hợp lệ' }, 400);
  }
  const data = body.data as Record<string, unknown>;
  if (!await validSignature(env, data, body.signature)) return reply({ error: 'Chữ ký payOS không hợp lệ' }, 401);
  await ensureSchema(env.DB);
  const link = await env.DB.prepare(`SELECT p.*, m.payment_link_id FROM payos_payment_links m
    JOIN payment_links p ON p.id = m.local_link_id WHERE m.order_code = ?`)
    .bind(Number.isSafeInteger(data.orderCode) ? data.orderCode : -1)
    .first<PaymentLinkRecord & { payment_link_id: string }>();
  // payOS sends signed sample payments when registering a webhook. No local mapping = no money.
  if (!link) return reply({ success: true, status: 'ignored' });
  if (body.code !== '00' || body.success !== true || data.code !== '00') {
    return reply({ error: 'Thanh toán payOS chưa thành công' }, 400);
  }
  if (data.paymentLinkId !== link.payment_link_id || data.amount !== link.expected_amount ||
      !Number.isSafeInteger(data.amount) || Number(data.amount) <= 0 || data.currency !== 'VND' ||
      data.accountNumber !== link.account_number || typeof data.reference !== 'string' || !data.reference.trim()) {
    return reply({ error: 'Thanh toán payOS không khớp đơn hàng' }, 400);
  }
  const eventId = `payos:${data.reference}`;
  const existing = await env.DB.prepare(`SELECT id FROM inbound_events
    WHERE channel = 'webhook' AND external_event_id = ? AND status IN ('processed', 'pending', 'duplicate')`)
    .bind(eventId).first();
  if (existing) return reply({ success: true, status: 'duplicate' });
  if (!['pending', 'underpaid', 'expired', 'paid', 'overpaid'].includes(link.status)) {
    return reply({ error: 'Đơn hàng đã hủy' }, 400);
  }
  // A signed sample is not settlement proof: require the real payOS order and bank reference.
  let remote: Record<string, unknown>;
  try {
    remote = await payosRequest(env, `/${data.orderCode}`);
  } catch {
    return reply({ error: 'Không thể xác minh thanh toán với payOS' }, 502);
  }
  const transactions = remote.transactions;
  if (remote.id !== link.payment_link_id || remote.orderCode !== data.orderCode ||
      remote.status !== 'PAID' || remote.amount !== link.expected_amount || remote.amountPaid !== link.expected_amount ||
      !Array.isArray(transactions) || !transactions.some((tx) => tx && tx.reference === data.reference && tx.amount === data.amount)) {
    return reply({ error: 'payOS chưa xác nhận giao dịch thanh toán' }, 400);
  }
  const parsed: ParsedTransactionResult = {
    is_transaction: true, bank_code: link.bank_code, bank_name: link.bank_name,
    amount: Number(data.amount), transaction_type: 'credit', order_id: link.order_code,
    reference_code: data.reference, account_number: link.account_number,
    sender_name: typeof data.counterAccountName === 'string' ? data.counterAccountName : null,
    sender_account: typeof data.counterAccountNumber === 'string' ? data.counterAccountNumber : null,
    sender_bank: typeof data.counterAccountBankName === 'string' ? data.counterAccountBankName : null,
    transaction_date: typeof data.transactionDateTime === 'string' ? data.transactionDateTime : null,
    balance_after: null, description: typeof data.description === 'string' ? data.description : link.title,
    raw_fields: { provider: 'payos' },
  };
  const outcome = await commitParsedTransaction({ db: env.DB, env, channel: 'webhook', externalEventId: eventId,
    sender: 'payOS', preview: parsed.description || '', rawData: rawBody, parsed, waitUntil });
  return reply({ success: true, ...outcome });
}
