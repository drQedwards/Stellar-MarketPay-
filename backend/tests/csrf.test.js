"use strict";

/**
 * backend/tests/csrf.test.js
 *
 * CSRF protection tests for issue #451 (and the shared harness for #1083).
 *
 * Verifies the double-submit cookie pattern enforced by
 * `backend/src/middleware/csrf.js`:
 *
 *   - `GET /api/auth/csrf-token` issues a token + sets the `csrf-token` cookie.
 *   - State-mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) without
 *     `X-CSRF-Token` are rejected with `403 Forbidden`.
 *   - State-mutating requests with a mismatched token are rejected with 403.
 *   - State-mutating requests with matching cookie + header pass CSRF.
 *   - Safe methods (`GET`) bypass CSRF.
 *   - Bootstrap routes (`/api/auth/*`, `/metrics`, `/health`,
 *     `/api/public/*`, `/api/developer/*`) bypass CSRF.
 */

const request = require("supertest");
const app = require("../src/server");
const {
  CSRF_HEADER_NAME,
  CSRF_COOKIE_NAME,
  fetchCsrf,
  getCookie,
} = require("../src/testUtils/csrfHelper");

describe("CSRF protection (#451)", () => {
  describe("GET /api/auth/csrf-token", () => {
    it("returns 200 with a token and sets the csrf-token cookie", async () => {
      const { token, cookie, res } = await fetchCsrf(app);
      expect(token.length).toBeGreaterThan(0);
      expect(cookie).toBeTruthy();
      // Not HttpOnly so the JS Axios interceptor can read or echo the token
      expect(
        (res.headers["set-cookie"] || []).find((c) =>
          c.startsWith(`${CSRF_COOKIE_NAME}=`),
        ),
      ).not.toContain("HttpOnly");
      // Strict same-site so cross-origin requests can't reuse the cookie
      expect(
        (res.headers["set-cookie"] || []).find((c) =>
          c.startsWith(`${CSRF_COOKIE_NAME}=`),
        ),
      ).toContain("SameSite=Strict");
    });

    it("can be called repeatedly and each response is independently usable", async () => {
      const a = await fetchCsrf(app);
      const b = await fetchCsrf(app);
      // Tokens differ — each call mints a fresh one
      expect(a.token).not.toBe(b.token);
    });
  });

  describe("missing / invalid CSRF tokens on mutating requests", () => {
    it("returns 403 on POST with no X-CSRF-Token header and no cookie", async () => {
      const res = await request(app).post("/api/jobs/drafts").send({ title: "x" });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 on PATCH with no X-CSRF-Token header and no cookie", async () => {
      const res = await request(app).patch("/api/jobs/abc/extend").send({ days: 7 });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 on PUT with no X-CSRF-Token header and no cookie", async () => {
      const res = await request(app)
        .put("/api/profiles/GABC123/encryption-key")
        .send({ encryptionPublicKey: "pk" });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 on DELETE with no X-CSRF-Token header and no cookie", async () => {
      const res = await request(app).delete("/api/jobs/j-123");
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 when header and cookie do not match", async () => {
      const { cookie } = await fetchCsrf(app);
      const res = await request(app)
        .post("/api/jobs/drafts")
        .set("Cookie", cookie)
        .set(CSRF_HEADER_NAME, "deliberately-wrong-token")
        .send({ title: "x" });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 when only the cookie is present (header missing)", async () => {
      const { cookie } = await fetchCsrf(app);
      const res = await request(app)
        .post("/api/jobs/drafts")
        .set("Cookie", cookie)
        .send({ title: "x" });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });

    it("returns 403 when only the header is present (cookie missing)", async () => {
      const { token } = await fetchCsrf(app);
      const res = await request(app)
        .post("/api/jobs/drafts")
        .set(CSRF_HEADER_NAME, token)
        .send({ title: "x" });
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty("error");
    });
  });

  describe("valid CSRF tokens", () => {
    it("passes the CSRF check on POST /api/jobs/drafts (then fails JWT as expected)", async () => {
      const { token, cookie } = await fetchCsrf(app);
      const res = await request(app)
        .post("/api/jobs/drafts")
        .set("Cookie", cookie)
        .set(CSRF_HEADER_NAME, token)
        .send({ title: "x" });

      // 401 means CSRF passed and we hit the JWT auth layer.
      // Anything BUT 403 means CSRF is satisfied.
      expect(res.status).not.toBe(403);
      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/token/i);
    });
  });

  describe("bypass behavior", () => {
    it("does not require CSRF on GET requests", async () => {
      const res = await request(app).get("/api/jobs");
      expect(res.status).not.toBe(403);
    });

    it("does not require CSRF on the auth bootstrap endpoint", async () => {
      const res = await request(app)
        .post("/api/auth")
        .send({ transaction: "AAAAA_INVALID_XDR" });
      // Should reach the auth handler (401 due to bad signature), not 403 CSRF.
      expect(res.status).not.toBe(403);
    });

    it("does not require CSRF on /metrics (Prometheus scrape)", async () => {
      const res = await request(app).get("/metrics");
      expect(res.status).not.toBe(403);
    });

    it("does not require CSRF on /health (liveness probe)", async () => {
      const res = await request(app).get("/health");
      expect(res.status).not.toBe(403);
    });

    it("does not require CSRF on /api/public/* (API-key authenticated)", async () => {
      const res = await request(app)
        .post("/api/public/anything")
        .send({ x: 1 });
      // 401/400/etc. acceptable; the request must not be 403'd for CSRF.
      expect(res.status).not.toBe(403);
    });

    it("does not require CSRF on /api/developer/* (API-key authenticated)", async () => {
      const res = await request(app)
        .post("/api/developer/keys")
        .send({ label: "test" });
      expect(res.status).not.toBe(403);
    });
  });
});
