import { createHmac } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createMemoryD1 } from './helpers/d1-sqlite';

const CLIENT_ID = 'payos-client';
const CHECKSUM_KEY = 'payos-checksum-key';
const hmac = (key: string, value: string) => createHmac('sha256', key).update(value).digest('hex');
function signature(data: Record<string, unknown>, key = CHECKSUM_KEY): string {
  const canonical = Object.keys(data).sort().map((name) => `${name}=${String(data[name])}`).join('&');
  return hmac(key, canonical);
}

function payosWebhook(orderCode: number, changes: Record<string, unknown> = {}) {
  const data = {
    code: '00', orderCode, amount: 125000, currency: 'VND', paymentLinkId: 'pl-1',
    reference: 'txn-1', accountNumber: '0123456789', description: `order-${orderCode}`,
    transactionDateTime: '2026-12-10 10:00:00', ...changes,
  };
  return { code: '00', success: true, data, signature: signature(data) };
}

describe('PayOS payment links and webhook integration', () => {
  let env: Env;
  let cookie: string;
  let mockFetch: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    env = {
      DB: createMemoryD1(), ADMIN_PASSWORD: 'payos-test-password', SESSION_SECRET: 'payos-test-session',
      ALLOW_LOCAL_WEBHOOKS: 'true', PAYOS_CLIENT_ID: CLIENT_ID, PAYOS_API_KEY: API_KEY,
      PAYOS_CHECKSUM_KEY: CHECKSUM_KEY,
    };
    const login = await worker.fetch(new Request('http://localhost/api/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'payos-test-password' }),
    }), env);
    expect(login.status).toBe(200);
    cookie = `pp_session=${login.headers.get('set-cookie')?.match(/pp_session=([^;]+)/)?.[1]}`;
    mockFetch = vi.fn();
    vi.stubGlobal('fetch', mockFetch);
  });

  afterEach(() => vi.unstubAllGlobals());

  async function createLink(orderCode = 70001) {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: `PayOS ${orderCode}`, order_code: String(orderCode),
        expected_amount: 125000, bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    return { response, json: await response.json() as any };
  }

  function createResponse() {
    const data = { orderCode: 1, amount: 125000, bin: '970436', accountNumber: '0123456789', currency: 'VND',
      status: 'PENDING', paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' };
    return Response.json({ code: '00', desc: 'success', data, signature: signature(data, CHECKSUM_KEY) });
  }

  function remoteGet(changes: Record<string, unknown> = {}) {
    return Response.json({ code: '00', data: {
      orderCode: 1, status: 'PAID', amount: 125000, amountPaid: 125000, id: 'pl-1',
      transactions: [{ reference: 'txn-1', amount: 125000 }], ...changes,
    } });
  }

  async function postWebhook(payload: unknown) {
    return worker.fetch(new Request('http://localhost/api/webhooks/payos', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    }), env);
  }

  async function count(table: string): Promise<number> {
    const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first<{ count: number }>();
    return Number(row?.count || 0);
  }

  it('creates authenticated PayOS link with signed request and reconciles the signed webhook once', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    const { response, json } = await createLink();
    expect(response.status).toBe(201);
    expect(json.payos).toMatchObject({ orderCode: 1, paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' });
    const list = await worker.fetch(new Request('http://localhost/api/payment-links', { headers: { Cookie: cookie } }), env);
    expect(((await list.json()) as any).data[0].payos_checkout_url).toBe('https://pay.payos.vn/web/pl-1');
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://api-merchant.payos.vn/v2/payment-requests');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('x-client-id')).toBe(CLIENT_ID);
    expect(new Headers(init.headers).get('x-api-key')).toBe(API_KEY);
    const request = JSON.parse(String(init.body));
    expect(request.orderCode).toBe(1);
    expect(request.signature).toBe(signature({ amount: request.amount, cancelUrl: request.cancelUrl,
      description: request.description, orderCode: request.orderCode, returnUrl: request.returnUrl }, CHECKSUM_KEY));
    const rule = await worker.fetch(new Request('http://localhost/api/webhooks', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'PayOS downstream', url: 'http://localhost/downstream', auth_type: 'none' }),
    }), env);
    expect(rule.status).toBe(201);
    mockFetch.mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input).includes('/v2/payment-requests/')) return remoteGet();
      if (String(input) === 'http://localhost/downstream') return Response.json({ success: true });
      throw new Error(`Unexpected fetch: ${String(input)}`);
    });
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
    const local = await env.DB.prepare('SELECT status FROM payment_links WHERE id = ?').bind(1).first<{ status: string }>();
    expect(local?.status).toBe('paid');
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
    expect(await count('webhook_deliveries')).toBe(1);
  });

  it('deduplicates simultaneous webhook replays', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70002);
    mockFetch.mockResolvedValue(remoteGet());
    const payload = payosWebhook(1);
    const responses = await Promise.all([postWebhook(payload), postWebhook(payload)]);
    expect(responses.every((response) => response.status === 200)).toBe(true);
    expect(await count('transactions')).toBe(1);
  });

  it('rejects bad signatures and mapped webhook amount, link, account, or currency mismatches', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70003);
    const invalid = payosWebhook(1);
    invalid.signature = 'bad';
    expect((await postWebhook(invalid)).status).toBe(401);
    for (const changes of [{ amount: 125001 }, { paymentLinkId: 'wrong-link' },
      { accountNumber: '999999' }, { currency: 'USD' }]) {
      expect((await postWebhook(payosWebhook(1, changes))).status).toBe(400);
    }
    expect(await count('transactions')).toBe(0);
  });

  it('ignores signed unknown orders and rejects mapped orders without confirmed matching payment', async () => {
    expect((await postWebhook(payosWebhook(79999))).status).toBe(200);
    expect(mockFetch).not.toHaveBeenCalled();
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70004);
    mockFetch.mockResolvedValueOnce(remoteGet({ status: 'PENDING' }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    mockFetch.mockResolvedValueOnce(remoteGet({ transactions: [{ reference: 'unrelated', amount: 125000 }] }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    expect(await count('transactions')).toBe(0);
  });

  it('rejects non-success webhook envelopes and provider lookup errors', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70006);
    const invalidCode = payosWebhook(1);
    invalidCode.data.code = '01';
    expect((await postWebhook(invalidCode)).status).toBe(400);
    const unsuccessful = payosWebhook(1);
    unsuccessful.success = false;
    expect((await postWebhook(unsuccessful)).status).toBe(400);
    mockFetch.mockResolvedValueOnce(new Response('upstream failure', { status: 502 }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(502);
    expect(await count('transactions')).toBe(0);
  });

  it('does not leave a local link when provider creation fails', async () => {
    mockFetch.mockResolvedValueOnce(Response.json({ code: 'error', desc: 'failed' }, { status: 500 }));
    expect((await createLink(70005)).response.status).toBeGreaterThanOrEqual(400);
    expect(await count('payos_payment_links')).toBe(0);
    expect(await count('payment_links')).toBe(0);
  });

  it('rejects fractional expected amounts before calling PayOS', async () => {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: 'Fractional amount', expected_amount: 125000.5,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(response.status).toBeGreaterThanOrEqual(400);
    expect(mockFetch).not.toHaveBeenCalled();
    expect(await count('payment_links')).toBe(0);
  });
  it('keeps ordinary payment-link creation unchanged', async () => {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Ordinary link', order_code: 'ordinary-1', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(response.status).toBe(201);
    const json = await response.json() as any;
    expect(json.data.title).toBe('Ordinary link');
    expect(json.payos).toBeUndefined();
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('rejects malformed requests, missing provider secrets, and unauthenticated creation', async () => {
    expect((await worker.fetch(new Request('http://localhost/api/webhooks/payos', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{',
    }), env)).status).toBe(400);
    const unauthenticated = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: 'No auth', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(unauthenticated.status).toBe(401);
    expect(mockFetch).not.toHaveBeenCalled();
    const missingEnv = { ...env, PAYOS_CHECKSUM_KEY: '' } as Env;
    const missing = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: 'Missing key', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), missingEnv);
    expect(missing.status).toBe(503);
    expect(mockFetch).not.toHaveBeenCalled();
  });
});
import worker from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createMemoryD1 } from './helpers/d1-sqlite';

const CLIENT_ID = 'payos-client';
const API_KEY = 'payos-api-key';
const CHECKSUM_KEY = 'payos-checksum-key';
const hmac = (key: string, value: string) => createHmac('sha256', key).update(value).digest('hex');
function signature(data: Record<string, unknown>, key = CHECKSUM_KEY): string {
  const canonical = Object.keys(data).sort().map((name) => `${name}=${String(data[name])}`).join('&');
  return hmac(key, canonical);
}

function payosWebhook(orderCode: number, changes: Record<string, unknown> = {}) {
  const data = {
    code: '00', orderCode, amount: 125000, currency: 'VND', paymentLinkId: 'pl-1',
    reference: 'txn-1', accountNumber: '0123456789', description: `order-${orderCode}`,
    transactionDateTime: '2026-12-10 10:00:00', ...changes,
  };
  return { code: '00', success: true, data, signature: signature(data) };
}

describe('PayOS payment links and webhook integration', () => {
  let env: Env;
  let cookie: string;
  let mockFetch: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    env = {
      DB: createMemoryD1(), ADMIN_PASSWORD: 'payos-test-password', SESSION_SECRET: 'payos-test-session',
      ALLOW_LOCAL_WEBHOOKS: 'true', PAYOS_CLIENT_ID: CLIENT_ID, PAYOS_API_KEY: API_KEY,
      PAYOS_CHECKSUM_KEY: CHECKSUM_KEY,
    };
    const login = await worker.fetch(new Request('http://localhost/api/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'payos-test-password' }),
    }), env);
    expect(login.status).toBe(200);
    cookie = `pp_session=${login.headers.get('set-cookie')?.match(/pp_session=([^;]+)/)?.[1]}`;
    mockFetch = vi.fn();
    vi.stubGlobal('fetch', mockFetch);
  });

  afterEach(() => vi.unstubAllGlobals());

  async function createLink(orderCode = 70001) {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: `PayOS ${orderCode}`, order_code: String(orderCode),
        expected_amount: 125000, bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    return { response, json: await response.json() as any };
  }

  function createResponse() {
    const data = { orderCode: 1, amount: 125000, bin: '970436', accountNumber: '0123456789', currency: 'VND',
      status: 'PENDING', paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' };
    return Response.json({ code: '00', desc: 'success', data, signature: signature(data, CHECKSUM_KEY) });
  }

  function remoteGet(changes: Record<string, unknown> = {}) {
    return Response.json({ code: '00', data: {
      orderCode: 1, status: 'PAID', amount: 125000, amountPaid: 125000, id: 'pl-1',
      transactions: [{ reference: 'txn-1', amount: 125000 }], ...changes,
    } });
  }

  async function postWebhook(payload: unknown) {
    return worker.fetch(new Request('http://localhost/api/webhooks/payos', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    }), env);
  }

  async function count(table: string): Promise<number> {
    const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first<{ count: number }>();
    return Number(row?.count || 0);
  }

  it('creates authenticated PayOS link with signed request and reconciles the signed webhook once', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    const { response, json } = await createLink();
    expect(response.status).toBe(201);
    expect(json.payos).toMatchObject({ orderCode: 1, paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' });
    const list = await worker.fetch(new Request('http://localhost/api/payment-links', { headers: { Cookie: cookie } }), env);
    expect(((await list.json()) as any).data[0].payos_checkout_url).toBe('https://pay.payos.vn/web/pl-1');
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://api-merchant.payos.vn/v2/payment-requests');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('x-client-id')).toBe(CLIENT_ID);
    expect(new Headers(init.headers).get('x-api-key')).toBe(API_KEY);
    const request = JSON.parse(String(init.body));
    expect(request.orderCode).toBe(1);
    expect(request.signature).toBe(signature({ amount: request.amount, cancelUrl: request.cancelUrl,
      description: request.description, orderCode: request.orderCode, returnUrl: request.returnUrl }, CHECKSUM_KEY));

    mockFetch.mockResolvedValueOnce(remoteGet());
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
    const local = await env.DB.prepare('SELECT status FROM payment_links WHERE id = ?').bind(1).first<{ status: string }>();
    expect(local?.status).toBe('paid');
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
  });

  it('deduplicates simultaneous webhook replays', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70002);
    mockFetch.mockResolvedValue(remoteGet());
    const payload = payosWebhook(1);
    const responses = await Promise.all([postWebhook(payload), postWebhook(payload)]);
    expect(responses.every((response) => response.status === 200)).toBe(true);
    expect(await count('transactions')).toBe(1);
  });

  it('rejects bad signatures and mapped webhook amount, link, account, or currency mismatches', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70003);
    const invalid = payosWebhook(1);
    invalid.signature = 'bad';
    expect((await postWebhook(invalid)).status).toBe(401);
    for (const changes of [{ amount: 125001 }, { paymentLinkId: 'wrong-link' },
      { accountNumber: '999999' }, { currency: 'USD' }]) {
      expect((await postWebhook(payosWebhook(1, changes))).status).toBe(400);
    }
    expect(await count('transactions')).toBe(0);
  });

  it('ignores signed unknown orders and rejects mapped orders without confirmed matching payment', async () => {
    expect((await postWebhook(payosWebhook(79999))).status).toBe(200);
    expect(mockFetch).not.toHaveBeenCalled();
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70004);
    mockFetch.mockResolvedValueOnce(remoteGet({ status: 'PENDING' }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    mockFetch.mockResolvedValueOnce(remoteGet({ transactions: [{ reference: 'unrelated', amount: 125000 }] }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    expect(await count('transactions')).toBe(0);
  });

  it('rejects non-success webhook envelopes and provider lookup errors', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70006);
    const invalidCode = payosWebhook(1);
    invalidCode.data.code = '01';
    expect((await postWebhook(invalidCode)).status).toBe(400);
    const unsuccessful = payosWebhook(1);
    unsuccessful.success = false;
    expect((await postWebhook(unsuccessful)).status).toBe(400);
    mockFetch.mockResolvedValueOnce(new Response('upstream failure', { status: 502 }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(502);
    expect(await count('transactions')).toBe(0);
  });

  it('does not leave a local link when provider creation fails', async () => {
    mockFetch.mockResolvedValueOnce(Response.json({ code: 'error', desc: 'failed' }, { status: 500 }));
    expect((await createLink(70005)).response.status).toBeGreaterThanOrEqual(400);
    expect(await count('payos_payment_links')).toBe(0);
    expect(await count('payment_links')).toBe(0);
  });

  it('keeps ordinary payment-link creation unchanged', async () => {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Ordinary link', order_code: 'ordinary-1', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(response.status).toBe(201);
    const json = await response.json() as any;
    expect(json.data.title).toBe('Ordinary link');
    expect(json.payos).toBeUndefined();
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('rejects malformed requests, missing provider secrets, and unauthenticated creation', async () => {
    expect((await worker.fetch(new Request('http://localhost/api/webhooks/payos', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{',
    }), env)).status).toBe(400);
    const unauthenticated = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: 'No auth', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(unauthenticated.status).toBe(401);
    expect(mockFetch).not.toHaveBeenCalled();

    const missingEnv = { ...env, PAYOS_CHECKSUM_KEY: '' } as Env;
    const missing = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: 'Missing key', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), missingEnv);
    expect(missing.status).toBe(503);
    expect(mockFetch).not.toHaveBeenCalled();
  });
});
import worker from '../src/worker/index';
import type { Env } from '../src/worker/env';
import { createMemoryD1 } from './helpers/d1-sqlite';

const CLIENT_ID = 'payos-client';
const API_KEY = 'payos-api-key';
const CHECKSUM_KEY = 'payos-checksum-key';
const hmac = (key: string, value: string) => createHmac('sha256', key).update(value).digest('hex');
function signature(data: Record<string, unknown>, key = CHECKSUM_KEY): string {
  const canonical = Object.keys(data).sort().map((name) => `${name}=${String(data[name])}`).join('&');
  return hmac(key, canonical);
}

type WebhookData = Record<string, any>;
function payosWebhook(orderCode: number, changes: Record<string, unknown> = {}) {
  const data = {
    code: '00', orderCode, amount: 125000, currency: 'VND', paymentLinkId: 'pl-1',
    reference: 'txn-1', accountNumber: '0123456789', description: `order-${orderCode}`,
    transactionDateTime: '2026-12-10 10:00:00', ...changes,
  };
  return { code: '00', success: true, data, signature: signature(data) };
}

describe('PayOS payment links and webhook integration', () => {
  let env: Env;
  let cookie: string;
  let mockFetch: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    env = {
      DB: createMemoryD1(), ADMIN_PASSWORD: 'payos-test-password', SESSION_SECRET: 'payos-test-session',
      ALLOW_LOCAL_WEBHOOKS: 'true', PAYOS_CLIENT_ID: CLIENT_ID, PAYOS_API_KEY: API_KEY,
      PAYOS_CHECKSUM_KEY: CHECKSUM_KEY,
    };
    const login = await worker.fetch(new Request('http://localhost/api/auth/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'payos-test-password' }),
    }), env);
    expect(login.status).toBe(200);
    cookie = `pp_session=${login.headers.get('set-cookie')?.match(/pp_session=([^;]+)/)?.[1]}`;
    mockFetch = vi.fn();
    vi.stubGlobal('fetch', mockFetch);
  });

  afterEach(() => vi.unstubAllGlobals());

  async function createLink(orderCode = 70001) {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'payos', title: `PayOS ${orderCode}`, order_code: String(orderCode),
        expected_amount: 125000, bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    return { response, json: await response.json() as any };
  }

  function createResponse() {
    const data = { orderCode: 1, amount: 125000, bin: '970436', accountNumber: '0123456789', currency: 'VND',
      status: 'PENDING', paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' };
    return Response.json({ code: '00', desc: 'success', data, signature: signature(data, CHECKSUM_KEY) });
  }

  function remoteGet(changes: Record<string, unknown> = {}) {
    return Response.json({ code: '00', data: {
      orderCode: 1, status: 'PAID', amount: 125000, amountPaid: 125000, id: 'pl-1',
      transactions: [{ reference: 'txn-1', amount: 125000 }], ...changes,
    } });
  }

  async function postWebhook(payload: unknown) {
    return worker.fetch(new Request('http://localhost/api/webhooks/payos', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    }), env);
  }

  async function count(table: string): Promise<number> {
    const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first<{ count: number }>();
    return Number(row?.count || 0);
  }

  it('creates authenticated PayOS link with signed request and reconciles the signed webhook once', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    const { response, json } = await createLink();
    expect(response.status).toBe(201);
    expect(json.payos).toMatchObject({ orderCode: 1, paymentLinkId: 'pl-1', checkoutUrl: 'https://pay.payos.vn/web/pl-1' });
    const [url, init] = mockFetch.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('https://api-merchant.payos.vn/v2/payment-requests');
    expect(init.method).toBe('POST');
    expect(new Headers(init.headers).get('x-client-id')).toBe(CLIENT_ID);
    expect(new Headers(init.headers).get('x-api-key')).toBe(API_KEY);
    const request = JSON.parse(String(init.body));
    expect(request.orderCode).toBe(1);
    expect(request.signature).toBe(signature({ amount: request.amount, cancelUrl: request.cancelUrl,
      description: request.description, orderCode: request.orderCode, returnUrl: request.returnUrl }, CHECKSUM_KEY));

    mockFetch.mockResolvedValueOnce(remoteGet());
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
    const local = await env.DB.prepare('SELECT status FROM payment_links WHERE id = ?').bind(1).first<{ status: string }>();
    expect(local?.status).toBe('paid');
    expect((await postWebhook(payosWebhook(1))).status).toBe(200);
    expect(await count('transactions')).toBe(1);
  });

  it('deduplicates simultaneous webhook replays', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70002);
    mockFetch.mockResolvedValue(remoteGet());
    const payload = payosWebhook(1);
    const responses = await Promise.all([postWebhook(payload), postWebhook(payload)]);
    expect(responses.every((response) => response.status === 200)).toBe(true);
    expect(await count('transactions')).toBe(1);
  });

  it('rejects bad signatures and mapped webhook amount, link, account, or currency mismatches', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70003);
    const invalid = payosWebhook(1);
    invalid.signature = 'bad';
    expect((await postWebhook(invalid)).status).toBe(401);
    for (const changes of [{ amount: 125001 }, { paymentLinkId: 'wrong-link' },
      { accountNumber: '999999' }, { currency: 'USD' }]) {
      expect((await postWebhook(payosWebhook(1, changes))).status).toBe(400);
    }
    expect(await count('transactions')).toBe(0);
  });

  it('ignores signed unknown orders and rejects mapped orders without confirmed matching payment', async () => {
    expect((await postWebhook(payosWebhook(79999))).status).toBe(200);
    expect(mockFetch).not.toHaveBeenCalled();
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70004);
    mockFetch.mockResolvedValueOnce(remoteGet({ status: 'PENDING' }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    mockFetch.mockResolvedValueOnce(remoteGet({ transactions: [{ reference: 'unrelated', amount: 125000 }] }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(400);
    expect(await count('transactions')).toBe(0);
  });

  it('rejects non-success webhook envelopes and provider lookup errors', async () => {
    mockFetch.mockResolvedValueOnce(createResponse());
    await createLink(70006);
    const invalidCode = payosWebhook(1);
    invalidCode.data.code = '01';
    expect((await postWebhook(invalidCode)).status).toBe(400);
    const unsuccessful = payosWebhook(1);
    unsuccessful.success = false;
    expect((await postWebhook(unsuccessful)).status).toBe(400);
    mockFetch.mockResolvedValueOnce(new Response('upstream failure', { status: 502 }));
    expect((await postWebhook(payosWebhook(1))).status).toBe(502);
    expect(await count('transactions')).toBe(0);
  });

  it('does not leave a local link when provider creation fails', async () => {
    mockFetch.mockResolvedValueOnce(Response.json({ code: 'error', desc: 'failed' }, { status: 500 }));
    expect((await createLink(70005)).response.status).toBeGreaterThanOrEqual(400);
    expect(await count('payos_payment_links')).toBe(0);
    expect(await count('payment_links')).toBe(0);
  });

  it('keeps ordinary payment-link creation unchanged', async () => {
    const response = await worker.fetch(new Request('http://localhost/api/payment-links', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Ordinary link', order_code: 'ordinary-1', expected_amount: 125000,
        bank_code: 'VCB', account_number: '0123456789', account_holder: 'Test User' }),
    }), env);
    expect(response.status).toBe(201);
    const json = await response.json() as any;
    expect(json.data.title).toBe('Ordinary link');
    expect(json.payos).toBeUndefined();
    expect(mockFetch).not.toHaveBeenCalled();
  });
});
