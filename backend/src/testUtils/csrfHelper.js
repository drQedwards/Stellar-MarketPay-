"use strict";

/**
 * Shared CSRF helpers for backend tests that exercise the Express app
 * via supertest.
 *
 * The app enforces a double-submit cookie pattern (csrf-csrf):
 *   1. GET /api/auth/csrf-token  → body.csrfToken + Set-Cookie: csrf-token=...
 *   2. Mutating requests must send the cookie AND X-CSRF-Token header
 *
 * Use these helpers so every suite does not re-implement the bootstrap.
 *
 * @example
 *   const { withCsrf } = require("../testUtils/csrfHelper");
 *   const res = await withCsrf(request(app).post("/api/jobs/drafts")).send({...});
 *
 * @example
 *   const { fetchCsrf } = require("../testUtils/csrfHelper");
 *   const { token, cookie } = await fetchCsrf(app);
 *   await request(app).post(url).set("Cookie", cookie).set("x-csrf-token", token);
 */

const request = require("supertest");

const CSRF_COOKIE_NAME = "csrf-token";
const CSRF_HEADER_NAME = "x-csrf-token";

/**
 * Extract a single cookie name=value pair from a Set-Cookie header list.
 * @param {import("supertest").Response} res
 * @param {string} name
 * @returns {string|undefined}
 */
function getCookie(res, name) {
  return (res.headers["set-cookie"] || [])
    .find((c) => c.startsWith(`${name}=`))
    ?.split(";")[0];
}

/**
 * Bootstrap a fresh CSRF token + matching cookie from the exempt endpoint.
 *
 * @param {import("express").Express} app - Express app under test
 * @returns {Promise<{ token: string, cookie: string, res: import("supertest").Response }>}
 */
async function fetchCsrf(app) {
  const res = await request(app).get("/api/auth/csrf-token");

  if (res.status !== 200) {
    throw new Error(
      `CSRF bootstrap failed: GET /api/auth/csrf-token returned ${res.status} ` +
        `(expected 200). Body: ${JSON.stringify(res.body)}`,
    );
  }

  const token = res.body && res.body.csrfToken;
  if (typeof token !== "string" || token.length === 0) {
    throw new Error(
      `CSRF bootstrap failed: response body missing csrfToken. Body: ${JSON.stringify(res.body)}`,
    );
  }

  const cookie = getCookie(res, CSRF_COOKIE_NAME);
  if (!cookie) {
    throw new Error(
      `CSRF bootstrap failed: Set-Cookie did not include ${CSRF_COOKIE_NAME}. ` +
        `Headers: ${JSON.stringify(res.headers["set-cookie"])}`,
    );
  }

  return { token, cookie, res };
}

/**
 * Attach a valid CSRF cookie + header to an existing supertest request.
 * Fetches a fresh token pair for each call (safe for parallel tests).
 *
 * @param {import("supertest").Test} req - supertest request chain (not yet awaited)
 * @param {import("express").Express} [app] - defaults to requiring ../server
 * @returns {Promise<import("supertest").Test>}
 */
async function withCsrf(req, app) {
  const expressApp = app || require("../server");
  const { token, cookie } = await fetchCsrf(expressApp);
  return req.set("Cookie", cookie).set(CSRF_HEADER_NAME, token);
}

/**
 * Convenience: perform a CSRF-authenticated mutating request in one step.
 *
 * @param {import("express").Express} app
 * @param {"post"|"put"|"patch"|"delete"} method
 * @param {string} url
 * @param {object} [body]
 * @returns {Promise<import("supertest").Response>}
 */
async function csrfRequest(app, method, url, body) {
  const { token, cookie } = await fetchCsrf(app);
  let chain = request(app)[method](url)
    .set("Cookie", cookie)
    .set(CSRF_HEADER_NAME, token);

  if (body !== undefined) {
    chain = chain.send(body);
  }
  return chain;
}

module.exports = {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  getCookie,
  fetchCsrf,
  withCsrf,
  csrfRequest,
};
