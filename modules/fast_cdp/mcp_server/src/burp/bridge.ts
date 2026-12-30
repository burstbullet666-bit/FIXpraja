const OMNI_HOST = process.env.BURP_OMNI_HOST || 'localhost';
const OMNI_PORT = process.env.BURP_OMNI_PORT || '8091';
const OMNI_BASE = process.env.BURP_OMNI_URL || `http://${OMNI_HOST}:${OMNI_PORT}`;

export async function callOmni(
  path: string,
  method: 'GET' | 'POST' = 'GET',
  body?: Record<string, unknown>
): Promise<unknown> {
  const url = `${OMNI_BASE}${path}`;
  const init: RequestInit = {
    method,
    headers: { 'Content-Type': 'application/json' },
  };
  if (body !== undefined && method !== 'GET') {
    init.body = JSON.stringify(body);
  }
  const res = await fetch(url, init);
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return { status: res.status, raw: text };
  }
}