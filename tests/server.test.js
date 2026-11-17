const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { verifyChain } = require('../src/repo/audit');

let db, app;
beforeEach(() => { db = openDb(':memory:'); app = createApp(db); });
afterEach(() => db.close());

test('GET /health returns ok', async () => {
  const res = await request(app).get('/health');
  expect(res.status).toBe(200);
  expect(res.body).toEqual({ status: 'ok' });
});

test('unknown route returns a generic 404 with stable code', async () => {
  const res = await request(app).get('/nope');
  expect(res.status).toBe(404);
  expect(res.body.error.code).toBe('NOT_FOUND');
});

test('oversized body is rejected, audited, and leaks no stack trace', async () => {
  const big = JSON.stringify({ data: 'x'.repeat(20 * 1024) });
  const res = await request(app).post('/anything').set('Content-Type', 'application/json').send(big);
  expect(res.status).toBe(413);
  expect(res.body.error.code).toBe('VALIDATION_FAILED');
  expect(JSON.stringify(res.body)).not.toMatch(/at\s.+\(.+:\d+:\d+\)/);
  const ev = db.prepare("SELECT * FROM audit_events WHERE action = 'input.rejected'").get();
  expect(ev.outcome).toBe('blocked');
  expect(verifyChain(db).ok).toBe(true);
});

test('malformed JSON is rejected with VALIDATION_FAILED', async () => {
  const res = await request(app).post('/anything').set('Content-Type', 'application/json').send('{bad json');
  expect(res.status).toBe(400);
  expect(res.body.error.code).toBe('VALIDATION_FAILED');
});
