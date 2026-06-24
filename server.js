import dotenv from "dotenv";
import express from "express";
import helmet from "helmet";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";

import { query } from "./db.js";
import { randomId, sha256, signPayload } from "./crypto.js";
import {
  createZcashPaymentAddress,
  normalizeZcashVerifyMode,
  verifyZcashPayment
} from "./zcash.js";

dotenv.config();

const app = express();
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'"],
        frameSrc: ["'self'", "https:", "http:"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'self'"]
      }
    }
  })
);
app.use(express.json());
const rateLimitStore = new Map();
const csrfCookieName = "shielded_csrf";
const requireExistingCollectorForMarketplace = true;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(enforceSameOriginForMutations);
app.use(ensureCsrfCookie);
app.use(requireCsrfForApiMutations);
app.use(express.static(path.join(__dirname, "..", "public")));
const verifyMode = normalizeZcashVerifyMode(
  process.env.ZCASH_VERIFY_MODE || process.env.MONERO_VERIFY_MODE || "stub"
);
const adminSessionCookieName = "snts_admin_session";
const adminSessionTtlSeconds = Number(process.env.ADMIN_SESSION_TTL_SECONDS || "43200");
const adminSessionSecret =
  process.env.ADMIN_SESSION_SECRET || process.env.PLATFORM_SIGNING_KEY || "dev_admin_session_secret";
const collectorSessionCookieName = "snts_collector_session";
const collectorSessionTtlSeconds = Number(process.env.COLLECTOR_SESSION_TTL_SECONDS || "2592000");
const collectorSessionSecret =
  process.env.COLLECTOR_SESSION_SECRET || process.env.PLATFORM_SIGNING_KEY || "dev_collector_session_secret";
const uuidRegex =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SUPPORT_WORD_BASE = [
  "alive", "anchor", "balance", "belong", "breathe", "calm", "care", "clarity", "compassion",
  "connection", "courage", "curiosity", "dream", "endure", "faith", "forgive", "future", "gentle",
  "grace", "gratitude", "grounded", "growth", "heal", "heart", "help", "hold", "hope", "kindness",
  "light", "listen", "love", "mercy", "mindful", "nourish", "patience", "peace", "persist", "purpose",
  "recovery", "relief", "renew", "resilience", "rest", "rise", "safe", "serenity", "smile", "solace",
  "spark", "stable", "stay", "strength", "support", "survive", "thrive", "tomorrow", "trust", "uplift",
  "value", "warmth", "whole", "worthy"
];
const LOCKED_CONTENT_CID =
  process.env.LOCKED_CONTENT_CID ||
  "ipfs://bafybeiaoqd653nna6lhet6zrqqmapp7y4vwsy3ipn3fh3r66ewk43kj3ly";
const LOCKED_COLLECTION_PREFIX = process.env.LOCKED_COLLECTION_PREFIX || "SNTS #";
const LOCKED_TITLE_PREFIX = process.env.LOCKED_TITLE_PREFIX || "SAY NO TO SUICIDE";

if (
  process.env.NODE_ENV === "production" &&
  (!process.env.ADMIN_SESSION_SECRET || !process.env.COLLECTOR_SESSION_SECRET)
) {
  throw new Error("Missing required session secrets for production environment");
}

function isUuid(value) {
  return typeof value === "string" && uuidRegex.test(value);
}

function supportWordByIndex(index) {
  const safe = Number.isFinite(index) && index >= 0 ? Math.floor(index) : 0;
  const base = SUPPORT_WORD_BASE[safe % SUPPORT_WORD_BASE.length];
  const cycle = Math.floor(safe / SUPPORT_WORD_BASE.length);
  if (cycle === 0) return base;
  return `${base}${String(cycle).padStart(4, "0")}`;
}

function artIdForSerial(serial) {
  return `${LOCKED_COLLECTION_PREFIX}${serial}`;
}

function metadataTemplateForSerial(serial) {
  return {
    title: `${LOCKED_TITLE_PREFIX} #${serial}`,
    seed: "AUTO",
    mintWord: "AUTO",
    statement: "AUTO",
    params: { palette: "ember" },
    viewerUrl: `${LOCKED_CONTENT_CID.replace(/\/+$/, "")}/index.html`
  };
}

function publicMintMetadata(metadata) {
  const clone = { ...(metadata || {}) };
  delete clone.viewerUrl;
  return clone;
}

function parseCookies(req) {
  const raw = req.headers.cookie;
  if (!raw) return {};
  return raw.split(";").reduce((acc, part) => {
    const idx = part.indexOf("=");
    if (idx < 0) return acc;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    acc[key] = decodeURIComponent(value);
    return acc;
  }, {});
}

function parseCookie(req, name) {
  const cookies = parseCookies(req);
  return cookies[name] || null;
}

function safeEqual(a, b) {
  const aBuf = Buffer.from(String(a || ""), "utf8");
  const bBuf = Buffer.from(String(b || ""), "utf8");
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function ensureCsrfCookie(req, res, next) {
  let token = parseCookie(req, csrfCookieName);
  if (!token) {
    token = crypto.randomBytes(32).toString("base64url");
    const secure = process.env.NODE_ENV === "production";
    res.cookie(csrfCookieName, token, {
      httpOnly: false,
      sameSite: "lax",
      secure,
      path: "/"
    });
  }
  next();
}

function requireCsrfForApiMutations(req, res, next) {
  if (!req.path.startsWith("/api/")) return next();
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return next();
  const cookieToken = parseCookie(req, csrfCookieName);
  const headerToken = String(req.headers["x-csrf-token"] || "");
  if (!cookieToken || !headerToken || !safeEqual(cookieToken, headerToken)) {
    return res.status(403).json({ error: "Invalid CSRF token" });
  }
  next();
}

function base64UrlEncode(str) {
  return Buffer.from(str, "utf8").toString("base64url");
}

function base64UrlDecode(str) {
  return Buffer.from(str, "base64url").toString("utf8");
}

function signAdminSessionPayload(payloadB64) {
  return crypto.createHmac("sha256", adminSessionSecret).update(payloadB64).digest("base64url");
}

function createAdminSessionToken() {
  const exp = Date.now() + adminSessionTtlSeconds * 1000;
  const payload = base64UrlEncode(JSON.stringify({ sub: "admin", exp }));
  const sig = signAdminSessionPayload(payload);
  return `${payload}.${sig}`;
}

function verifyAdminSessionToken(token) {
  if (!token || typeof token !== "string") return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = signAdminSessionPayload(payload);
  if (!safeEqual(sig, expected)) return null;
  try {
    const data = JSON.parse(base64UrlDecode(payload));
    if (!data || data.sub !== "admin" || typeof data.exp !== "number") return null;
    if (Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function setAdminSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production";
  res.cookie(adminSessionCookieName, token, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: adminSessionTtlSeconds * 1000
  });
}

function clearAdminSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production";
  res.clearCookie(adminSessionCookieName, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/"
  });
}

function collectorSessionKey() {
  return crypto.createHash("sha256").update(collectorSessionSecret).digest();
}

function encryptCollectorSession(payloadObj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", collectorSessionKey(), iv);
  const plaintext = Buffer.from(JSON.stringify(payloadObj), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64url")}.${ciphertext.toString("base64url")}.${tag.toString("base64url")}`;
}

function decryptCollectorSession(token) {
  try {
    const [ivB64, dataB64, tagB64] = String(token || "").split(".");
    if (!ivB64 || !dataB64 || !tagB64) return null;
    const iv = Buffer.from(ivB64, "base64url");
    const ciphertext = Buffer.from(dataB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", collectorSessionKey(), iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const payload = JSON.parse(plaintext.toString("utf8"));
    if (!payload || typeof payload !== "object") return null;
    if (typeof payload.exp !== "number" || Date.now() > payload.exp) return null;
    if (!normalizeCollectorAlias(payload.alias)) return null;
    if (!normalizeCollectorKey(payload.collectorKey)) return null;
    return {
      alias: normalizeCollectorAlias(payload.alias),
      collectorKey: normalizeCollectorKey(payload.collectorKey),
      exp: payload.exp
    };
  } catch {
    return null;
  }
}

function createCollectorSessionToken(alias, collectorKey) {
  const exp = Date.now() + collectorSessionTtlSeconds * 1000;
  return encryptCollectorSession({
    alias: normalizeCollectorAlias(alias),
    collectorKey: normalizeCollectorKey(collectorKey),
    exp
  });
}

function getCollectorSession(req) {
  const token = parseCookie(req, collectorSessionCookieName);
  return decryptCollectorSession(token);
}

function setCollectorSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production";
  res.cookie(collectorSessionCookieName, token, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: collectorSessionTtlSeconds * 1000
  });
}

function clearCollectorSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production";
  res.clearCookie(collectorSessionCookieName, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/"
  });
}

function enforceSameOriginForMutations(req, res, next) {
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
    return next();
  }
  const origin = req.headers.origin;
  if (!origin) return next();
  try {
    const originHost = new URL(origin).host;
    const requestHost = req.headers.host;
    if (originHost && requestHost && originHost === requestHost) {
      return next();
    }
    return res.status(403).json({ error: "Cross-origin request blocked" });
  } catch {
    return res.status(403).json({ error: "Invalid origin header" });
  }
}

function rateLimit(keyName, maxHits, windowMs) {
  return (req, res, next) => {
    const now = Date.now();
    const bucketKey = `${keyName}:${req.ip || req.socket?.remoteAddress || "unknown"}`;
    const bucket = rateLimitStore.get(bucketKey) || { count: 0, resetAt: now + windowMs };
    if (now > bucket.resetAt) {
      bucket.count = 0;
      bucket.resetAt = now + windowMs;
    }
    bucket.count += 1;
    rateLimitStore.set(bucketKey, bucket);
    if (bucket.count > maxHits) {
      return res.status(429).json({ error: "Too many requests. Please wait and try again." });
    }
    next();
  };
}

function normalizeCollectorAlias(value) {
  if (!value || typeof value !== "string") return "";
  return value.trim();
}

function normalizeCollectorKey(value) {
  if (!value || typeof value !== "string") return "";
  return value.trim();
}

function collectorKeyHash(value) {
  return sha256(normalizeCollectorKey(value));
}

function resolveCollectorCredentials(req, ownerProfileId, collectorKey) {
  const owner = normalizeCollectorAlias(ownerProfileId);
  const key = normalizeCollectorKey(collectorKey);
  if (owner && key) return { ownerProfileId: owner, collectorKey: key };
  const session = getCollectorSession(req);
  if (session) {
    return {
      ownerProfileId: owner || session.alias,
      collectorKey: key || session.collectorKey
    };
  }
  return { ownerProfileId: owner, collectorKey: key };
}

async function assertCollectorAccess(ownerProfileId, collectorKey) {
  const owner = normalizeCollectorAlias(ownerProfileId);
  const key = normalizeCollectorKey(collectorKey);
  if (!owner || !key) {
    return { ok: false, error: "ownerProfileId and collectorKey are required", code: 400 };
  }
  const profileResult = await query(
    `
    SELECT owner_profile_id, collector_key_hash
    FROM collector_profiles
    WHERE owner_profile_id = $1
  `,
    [owner]
  );
  const profile = profileResult.rows[0];
  if (!profile) {
    return { ok: false, error: "Collector profile not found", code: 404 };
  }
  if (profile.collector_key_hash !== collectorKeyHash(key)) {
    return { ok: false, error: "Invalid collector key", code: 401 };
  }
  return { ok: true, ownerProfileId: owner };
}

async function ensureCollectorProfile(ownerProfileId, providedCollectorKey = "") {
  const owner = normalizeCollectorAlias(ownerProfileId);
  const key = normalizeCollectorKey(providedCollectorKey);
  if (!owner) {
    return { ok: false, error: "buyerAlias is required", code: 400 };
  }

  const profileResult = await query(
    `
    SELECT owner_profile_id, collector_key_hash
    FROM collector_profiles
    WHERE owner_profile_id = $1
  `,
    [owner]
  );
  const profile = profileResult.rows[0];
  if (!profile) {
    const issuedCollectorKey = key || (randomId() + randomId());
    const issuedBackupSecret = randomId() + randomId();
    await query(
      `
      INSERT INTO collector_profiles (owner_profile_id, collector_key_hash, backup_secret_hash)
      VALUES ($1, $2, $3)
    `,
      [owner, collectorKeyHash(issuedCollectorKey), sha256(issuedBackupSecret)]
    );
    return {
      ok: true,
      ownerProfileId: owner,
      issuedCollectorKey,
      issuedBackupSecret
    };
  }

  if (!key || profile.collector_key_hash !== collectorKeyHash(key)) {
    return {
      ok: false,
      error: "Invalid collector key for this alias. Provide the existing collector key.",
      code: 401
    };
  }

  return { ok: true, ownerProfileId: owner, issuedCollectorKey: null, issuedBackupSecret: null };
}

async function recordMarketplaceTransfer({
  mintId,
  tokenId,
  fromOwnerProfileId,
  toOwnerProfileId,
  saleAmountZec
}) {
  const idxResult = await query(
    `
    SELECT COALESCE(MAX(transfer_index), 0)::int AS last_idx
    FROM transfer_certificates
    WHERE token_id = $1
  `,
    [tokenId]
  );
  const transferIndex = Number(idxResult.rows[0]?.last_idx || 0) + 1;

  const payload = {
    certVersion: "snts-transfer-cert-v1",
    tokenId,
    mintId,
    transferIndex,
    fromOwnerProfileId,
    toOwnerProfileId,
    saleTxHash: null,
    saleAmountZec,
    metadataHash: sha256(JSON.stringify({ tokenId, mintId, transferIndex })),
    issuedAt: new Date().toISOString()
  };
  const certSig = signPayload(payload, process.env.PLATFORM_SIGNING_KEY || "dev_key");

  await query(
    `
    INSERT INTO transfer_certificates (
      id, mint_id, token_id, transfer_index,
      from_owner_profile_id, to_owner_profile_id,
      sale_tx_hash, sale_amount_xmr,
      cert_version, payload_json, cert_sig
    ) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9, $10)
  `,
    [
      randomId(),
      mintId,
      tokenId,
      transferIndex,
      fromOwnerProfileId,
      toOwnerProfileId,
      saleAmountZec ?? null,
      payload.certVersion,
      payload,
      certSig
    ]
  );

  await query(
    `
    UPDATE ownership_claims
    SET owner_profile_id = $2,
        claimed_at = NOW()
    WHERE mint_id = $1
  `,
    [mintId, toOwnerProfileId]
  );

  await query(
    `
    UPDATE mints
    SET status = 'claimed',
        updated_at = NOW()
    WHERE id = $1
  `,
    [mintId]
  );

  return { transferIndex, certSig };
}

function requireAdmin(req, res, next) {
  const token = parseCookie(req, adminSessionCookieName);
  const session = verifyAdminSessionToken(token);
  if (!session) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

async function getSetting(key) {
  const result = await query("SELECT value FROM settings WHERE key = $1", [key]);
  return result.rows[0]?.value || null;
}

async function setSetting(key, value) {
  await query(
    `
    INSERT INTO settings (key, value)
    VALUES ($1, $2)
    ON CONFLICT (key)
    DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
  `,
    [key, value]
  );
}

async function getApprovedMintCount() {
  const result = await query(
    `
    SELECT COUNT(*)::bigint AS total
    FROM mints
    WHERE status IN ('paid', 'claimed')
  `
  );
  return Number(result.rows[0]?.total || 0);
}

function metadataHash(metadata) {
  try {
    return sha256(JSON.stringify(metadata || {}));
  } catch {
    return sha256("{}");
  }
}

async function issueMintCertificate({
  mintId,
  tokenId,
  txHash,
  artId,
  metadata,
  verifyModeValue,
  confirmations = null,
  blockHeight = null
}) {
  const payload = {
    certVersion: "snts-mint-cert-v1",
    mintId,
    tokenId,
    artId,
    txHash,
    metadataHash: metadataHash(metadata),
    verifyMode: verifyModeValue,
    confirmations,
    blockHeight,
    issuedAt: new Date().toISOString()
  };
  const certSig = signPayload(payload, process.env.PLATFORM_SIGNING_KEY || "dev_key");

  await query(
    `
    INSERT INTO mint_certificates (
      id, mint_id, token_id, cert_version, tx_hash, block_height, confirmations,
      verify_mode, payload_json, cert_sig, issued_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
    ON CONFLICT (mint_id)
    DO UPDATE SET
      token_id = EXCLUDED.token_id,
      cert_version = EXCLUDED.cert_version,
      tx_hash = EXCLUDED.tx_hash,
      block_height = EXCLUDED.block_height,
      confirmations = EXCLUDED.confirmations,
      verify_mode = EXCLUDED.verify_mode,
      payload_json = EXCLUDED.payload_json,
      cert_sig = EXCLUDED.cert_sig,
      issued_at = NOW()
  `,
    [
      randomId(),
      mintId,
      tokenId,
      payload.certVersion,
      txHash,
      blockHeight,
      confirmations,
      verifyModeValue,
      payload,
      certSig
    ]
  );

  return { payload, certSig };
}

app.get("/health", (_req, res) => {
  res.json({ ok: true, verifyMode });
});

app.post("/api/collector/auth/login", rateLimit("collector_auth_login", 10, 15 * 60 * 1000), async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const alias = normalizeCollectorAlias(req.body?.ownerProfileId || req.body?.alias);
  const collectorKey = normalizeCollectorKey(req.body?.collectorKey);
  if (!alias || !collectorKey) {
    return res.status(400).json({ error: "ownerProfileId (alias) and collectorKey are required" });
  }
  const access = await assertCollectorAccess(alias, collectorKey);
  if (!access.ok) {
    return res.status(access.code).json({ error: access.error });
  }
  const token = createCollectorSessionToken(alias, collectorKey);
  setCollectorSessionCookie(res, token);
  return res.json({ ok: true, ownerProfileId: alias });
});

app.get("/api/collector/auth/me", (req, res) => {
  const session = getCollectorSession(req);
  if (!session) return res.status(401).json({ authenticated: false });
  return res.json({
    authenticated: true,
    ownerProfileId: session.alias,
    expiresAt: new Date(session.exp).toISOString()
  });
});

app.post("/api/collector/auth/logout", (_req, res) => {
  clearCollectorSessionCookie(res);
  return res.json({ ok: true });
});

app.post("/api/admin/auth/login", rateLimit("admin_auth_login", 8, 15 * 60 * 1000), (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const { password } = req.body || {};
  const expected = process.env.ADMIN_LOGIN_PASSWORD || process.env.ADMIN_API_KEY;
  if (!expected || !password || password !== expected) {
    return res.status(401).json({ error: "Invalid admin credentials" });
  }
  const token = createAdminSessionToken();
  setAdminSessionCookie(res, token);
  res.json({ ok: true });
});

app.post("/api/admin/auth/logout", (_req, res) => {
  clearAdminSessionCookie(res);
  res.json({ ok: true });
});

app.get("/api/admin/auth/me", (req, res) => {
  const token = parseCookie(req, adminSessionCookieName);
  const session = verifyAdminSessionToken(token);
  if (!session) {
    return res.status(401).json({ authenticated: false });
  }
  return res.json({ authenticated: true, expiresAt: new Date(session.exp).toISOString() });
});

app.post("/api/collector/tokens", async (req, res) => {
  const creds = resolveCollectorCredentials(req, req.body?.ownerProfileId, req.body?.collectorKey);
  const access = await assertCollectorAccess(creds.ownerProfileId, creds.collectorKey);
  if (!access.ok) {
    return res.status(access.code).json({ error: access.error });
  }
  const ownerProfileId = access.ownerProfileId;

  const result = await query(
    `
    SELECT m.token_id, m.art_id, m.tx_hash, m.minted_at, oc.claimed_at, m.metadata_json
    FROM ownership_claims oc
    JOIN mints m ON m.id = oc.mint_id
    WHERE oc.owner_profile_id = $1
      AND m.status IN ('paid', 'claimed')
    ORDER BY m.created_at DESC
  `,
    [ownerProfileId]
  );
  const tokens = result.rows.map((row) => ({
    tokenId: row.token_id,
    artId: row.art_id,
    txHash: row.tx_hash,
    mintedAt: row.minted_at,
    claimedAt: row.claimed_at,
    metadata: publicMintMetadata(row.metadata_json || {})
  }));
  return res.json({ ownerProfileId, tokens });
});

app.get("/api/marketplace/listings", async (_req, res) => {
  const result = await query(
    `
    SELECT
      l.id,
      l.token_id,
      l.seller_owner_profile_id,
      l.list_price_xmr,
      l.status,
      l.created_at,
      m.art_id,
      m.metadata_json,
      m.minted_at
    FROM marketplace_listings l
    JOIN mints m ON m.id = l.mint_id
    WHERE l.status = 'open'
    ORDER BY l.created_at DESC
  `
  );
  const listings = result.rows.map((row) => ({
    listingId: row.id,
    tokenId: row.token_id,
    sellerAlias: row.seller_owner_profile_id,
    priceZec: Number(row.list_price_xmr),
    status: row.status,
    createdAt: row.created_at,
    artId: row.art_id,
    mintedAt: row.minted_at,
    metadata: publicMintMetadata(row.metadata_json || {})
  }));
  return res.json({ listings });
});

app.post("/api/marketplace/listings/:listingId/intent", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const { listingId } = req.params;
  const intentType = String(req.body?.intentType || "").trim().toLowerCase();
  const creds = resolveCollectorCredentials(req, req.body?.buyerAlias, req.body?.buyerCollectorKey);
  const buyerAlias = creds.ownerProfileId;
  const buyerCollectorKey = creds.collectorKey;
  const note = String(req.body?.note || "").trim();

  if (!["buy_now", "offer"].includes(intentType)) {
    return res.status(400).json({ error: "intentType must be buy_now or offer" });
  }

  let buyerOwnerProfileId = buyerAlias;
  if (requireExistingCollectorForMarketplace) {
    const access = await assertCollectorAccess(buyerAlias, buyerCollectorKey);
    if (!access.ok) return res.status(access.code).json({ error: access.error });
    buyerOwnerProfileId = access.ownerProfileId;
  } else {
    const buyerProfile = await ensureCollectorProfile(buyerAlias, buyerCollectorKey);
    if (!buyerProfile.ok) return res.status(buyerProfile.code).json({ error: buyerProfile.error });
    buyerOwnerProfileId = buyerProfile.ownerProfileId;
  }

  const listingResult = await query(
    `
    SELECT id, mint_id, token_id, seller_owner_profile_id, list_price_xmr, status
    FROM marketplace_listings
    WHERE id = $1
    LIMIT 1
  `,
    [listingId]
  );
  const listing = listingResult.rows[0];
  if (!listing) return res.status(404).json({ error: "Listing not found" });
  if (listing.status !== "open") {
    return res.status(409).json({ error: "Listing is not open for new intents" });
  }
  if (listing.seller_owner_profile_id === buyerOwnerProfileId) {
    return res.status(400).json({ error: "Seller cannot buy own listing" });
  }

  const offeredPriceZec =
    intentType === "buy_now"
      ? Number(listing.list_price_xmr)
      : Number(req.body?.offeredPriceZec ?? req.body?.offeredPriceXmr);
  if (!Number.isFinite(offeredPriceZec) || offeredPriceZec <= 0) {
    return res.status(400).json({ error: "offeredPriceZec must be greater than zero" });
  }

  const intentId = randomId();
  const status = intentType === "buy_now" ? "accepted" : "pending";
  await query(
    `
    INSERT INTO marketplace_intents (
      id, listing_id, token_id, seller_owner_profile_id, buyer_owner_profile_id,
      intent_type, offered_price_xmr, status, note
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
  `,
    [
      intentId,
      listing.id,
      listing.token_id,
      listing.seller_owner_profile_id,
      buyerOwnerProfileId,
      intentType,
      offeredPriceZec,
      status,
      note || null
    ]
  );

  let transferCertificate = null;
  if (intentType === "buy_now") {
    await query(
      `
      UPDATE marketplace_listings
      SET status = 'sold', updated_at = NOW()
      WHERE id = $1
    `,
      [listing.id]
    );
    await query(
      `
      UPDATE marketplace_intents
      SET status = 'cancelled', updated_at = NOW()
      WHERE listing_id = $1
        AND id <> $2
        AND status = 'pending'
    `,
      [listing.id, intentId]
    );
    transferCertificate = await recordMarketplaceTransfer({
      mintId: listing.mint_id,
      tokenId: listing.token_id,
      fromOwnerProfileId: listing.seller_owner_profile_id,
      toOwnerProfileId: buyerOwnerProfileId,
      saleAmountZec: offeredPriceZec
    });
  }

  return res.json({
    ok: true,
    intent: {
      intentId,
      listingId: listing.id,
      tokenId: listing.token_id,
      sellerAlias: listing.seller_owner_profile_id,
      buyerAlias: buyerOwnerProfileId,
      intentType,
      offeredPriceZec,
      status
    },
    transferCertificate
  });
});

app.post("/api/collector/listings", async (req, res) => {
  const creds = resolveCollectorCredentials(req, req.body?.ownerProfileId, req.body?.collectorKey);
  const access = await assertCollectorAccess(creds.ownerProfileId, creds.collectorKey);
  if (!access.ok) {
    return res.status(access.code).json({ error: access.error });
  }
  const ownerProfileId = access.ownerProfileId;
  const tokenId = String(req.body?.tokenId || "").trim();
  const priceZec = Number(req.body?.priceZec ?? req.body?.priceXmr);
  if (!tokenId) return res.status(400).json({ error: "tokenId is required" });
  if (!Number.isFinite(priceZec) || priceZec <= 0) {
    return res.status(400).json({ error: "priceZec must be greater than zero" });
  }

  const ownerTokenResult = await query(
    `
    SELECT m.id AS mint_id, m.token_id
    FROM ownership_claims oc
    JOIN mints m ON m.id = oc.mint_id
    WHERE oc.owner_profile_id = $1
      AND m.token_id = $2
      AND m.status IN ('paid', 'claimed')
    LIMIT 1
  `,
    [ownerProfileId, tokenId]
  );
  const owned = ownerTokenResult.rows[0];
  if (!owned) {
    return res.status(403).json({ error: "You do not own this token" });
  }

  const existing = await query(
    `
    SELECT id
    FROM marketplace_listings
    WHERE token_id = $1
      AND status = 'open'
    LIMIT 1
  `,
    [tokenId]
  );
  if (existing.rows[0]) {
    return res.status(409).json({ error: "Token is already listed for sale" });
  }

  const listingId = randomId();
  await query(
    `
    INSERT INTO marketplace_listings (
      id, mint_id, token_id, seller_owner_profile_id, list_price_xmr, status
    ) VALUES ($1, $2, $3, $4, $5, 'open')
  `,
    [listingId, owned.mint_id, tokenId, ownerProfileId, priceZec]
  );

  return res.json({
    ok: true,
    listing: {
      listingId,
      tokenId,
      sellerAlias: ownerProfileId,
      priceZec,
      status: "open"
    }
  });
});

app.post("/api/collector/listings/:listingId/cancel", async (req, res) => {
  const creds = resolveCollectorCredentials(req, req.body?.ownerProfileId, req.body?.collectorKey);
  const access = await assertCollectorAccess(creds.ownerProfileId, creds.collectorKey);
  if (!access.ok) {
    return res.status(access.code).json({ error: access.error });
  }
  const ownerProfileId = access.ownerProfileId;
  const { listingId } = req.params;

  const result = await query(
    `
    UPDATE marketplace_listings
    SET status = 'cancelled',
        updated_at = NOW()
    WHERE id = $1
      AND seller_owner_profile_id = $2
      AND status = 'open'
    RETURNING id, token_id, seller_owner_profile_id, list_price_xmr, status
  `,
    [listingId, ownerProfileId]
  );
  const listing = result.rows[0];
  if (!listing) {
    return res.status(404).json({ error: "Open listing not found for this collector" });
  }
  return res.json({
    ok: true,
    listing: {
      listingId: listing.id,
      tokenId: listing.token_id,
      sellerAlias: listing.seller_owner_profile_id,
      priceZec: Number(listing.list_price_xmr),
      status: listing.status
    }
  });
});

app.get("/api/admin/settings/wallet", requireAdmin, async (_req, res) => {
  const receivingWalletAddress = await getSetting("receiving_wallet_address");
  res.json({ receivingWalletAddress });
});

app.get("/api/admin/mints/review-queue", requireAdmin, async (_req, res) => {
  const result = await query(
    `
    SELECT
      m.id AS mint_id,
      m.art_id,
      m.amount_xmr,
      m.payment_address,
      m.payment_account_index,
      m.payment_subaddress_index,
      m.status,
      m.content_cid,
      m.created_at,
      ps.tx_hash,
      ps.status AS payment_submission_status,
      ps.submitted_by,
      ps.created_at AS submitted_at
    FROM mints m
    JOIN LATERAL (
      SELECT tx_hash, status, submitted_by, created_at
      FROM payment_submissions
      WHERE mint_id = m.id
      ORDER BY created_at DESC
      LIMIT 1
    ) ps ON TRUE
    WHERE m.status = 'awaiting_review'
    ORDER BY ps.created_at DESC
  `
  );

  res.json({ queue: result.rows });
});

app.get("/api/admin/marketplace/listings", requireAdmin, async (_req, res) => {
  const result = await query(
    `
    SELECT
      l.id,
      l.token_id,
      l.seller_owner_profile_id,
      l.list_price_xmr,
      l.status,
      l.created_at,
      l.updated_at,
      m.art_id
    FROM marketplace_listings l
    JOIN mints m ON m.id = l.mint_id
    ORDER BY l.created_at DESC
  `
  );
  res.json({ listings: result.rows });
});

app.get("/api/admin/marketplace/intents", requireAdmin, async (_req, res) => {
  const result = await query(
    `
    SELECT
      i.id,
      i.listing_id,
      i.token_id,
      i.seller_owner_profile_id,
      i.buyer_owner_profile_id,
      i.intent_type,
      i.offered_price_xmr,
      i.status,
      i.note,
      i.created_at,
      i.updated_at,
      m.art_id
    FROM marketplace_intents i
    JOIN mints m ON m.token_id = i.token_id
    ORDER BY i.created_at DESC
  `
  );
  res.json({ intents: result.rows });
});

app.post("/api/admin/marketplace/intents/:intentId/decision", requireAdmin, async (req, res) => {
  const { intentId } = req.params;
  const approve = Boolean(req.body?.approve);

  const intentResult = await query(
    `
    SELECT i.*, l.mint_id, l.status AS listing_status
    FROM marketplace_intents i
    JOIN marketplace_listings l ON l.id = i.listing_id
    WHERE i.id = $1
    LIMIT 1
  `,
    [intentId]
  );
  const intent = intentResult.rows[0];
  if (!intent) return res.status(404).json({ error: "Intent not found" });
  if (intent.status !== "pending") {
    return res.status(409).json({ error: "Only pending intents can be reviewed" });
  }

  if (!approve) {
    await query(
      `
      UPDATE marketplace_intents
      SET status = 'rejected', updated_at = NOW()
      WHERE id = $1
    `,
      [intentId]
    );
    return res.json({ ok: true, status: "rejected" });
  }

  if (intent.listing_status !== "open") {
    return res.status(409).json({ error: "Listing is not open anymore" });
  }

  await query(
    `
    UPDATE marketplace_intents
    SET status = 'accepted', updated_at = NOW()
    WHERE id = $1
  `,
    [intentId]
  );
  await query(
    `
    UPDATE marketplace_intents
    SET status = 'cancelled', updated_at = NOW()
    WHERE listing_id = $1
      AND id <> $2
      AND status = 'pending'
  `,
    [intent.listing_id, intentId]
  );
  await query(
    `
    UPDATE marketplace_listings
    SET status = 'sold', updated_at = NOW()
    WHERE id = $1
  `,
    [intent.listing_id]
  );

  const transferCertificate = await recordMarketplaceTransfer({
    mintId: intent.mint_id,
    tokenId: intent.token_id,
    fromOwnerProfileId: intent.seller_owner_profile_id,
    toOwnerProfileId: intent.buyer_owner_profile_id,
    saleAmountZec: Number(intent.offered_price_xmr)
  });

  return res.json({
    ok: true,
    status: "accepted",
    transferCertificate
  });
});

app.post("/api/admin/marketplace/listings/:listingId/status", requireAdmin, async (req, res) => {
  const { listingId } = req.params;
  const status = String(req.body?.status || "").trim().toLowerCase();
  if (!["open", "cancelled", "sold"].includes(status)) {
    return res.status(400).json({ error: "status must be one of: open, cancelled, sold" });
  }
  const result = await query(
    `
    UPDATE marketplace_listings
    SET status = $2,
        updated_at = NOW()
    WHERE id = $1
    RETURNING id, token_id, seller_owner_profile_id, list_price_xmr, status, updated_at
  `,
    [listingId, status]
  );
  const listing = result.rows[0];
  if (!listing) return res.status(404).json({ error: "Listing not found" });
  res.json({ ok: true, listing });
});

app.post("/api/admin/settings/wallet", requireAdmin, async (req, res) => {
  const { receivingWalletAddress } = req.body;
  if (!receivingWalletAddress || receivingWalletAddress.length < 20) {
    return res.status(400).json({ error: "Invalid Zcash wallet address" });
  }

  await setSetting("receiving_wallet_address", receivingWalletAddress.trim());
  await setSetting("zcash_network", process.env.ZCASH_NETWORK || process.env.MONERO_NETWORK || "mainnet");

  res.json({ ok: true });
});

app.get("/api/mints/next-config", async (_req, res) => {
  const mintedCount = await getApprovedMintCount();
  const mintSerial = mintedCount + 1;
  res.json({
    mintedCount,
    artId: artIdForSerial(mintSerial),
    metadata: publicMintMetadata(metadataTemplateForSerial(mintSerial))
  });
});

app.post("/api/mints", async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const creds = resolveCollectorCredentials(req, req.body?.buyerAlias, req.body?.collectorKey);
  const buyerAlias = creds.ownerProfileId;
  const collectorKey = creds.collectorKey;

  const receivingWalletAddress = await getSetting("receiving_wallet_address");
  if (!receivingWalletAddress) {
    return res.status(400).json({ error: "Receiving wallet not configured by admin" });
  }

  const totalMintResult = await query("SELECT COUNT(*)::bigint AS total FROM mints");
  const mintOrdinal = Number(totalMintResult.rows[0]?.total || 0);
  const approvedMintCount = await getApprovedMintCount();
  const mintSerial = approvedMintCount + 1;
  const mintId = randomId();
  const artId = artIdForSerial(mintSerial);
  const contentCid = LOCKED_CONTENT_CID;
  const normalizedMetadata = metadataTemplateForSerial(mintSerial);
  // Enforce unique one-render-per-mint seed regardless of user-provided value.
  normalizedMetadata.seed = mintId;
  const mintWordValue = String(normalizedMetadata.mintWord || "").trim().toUpperCase();
  if (!normalizedMetadata.mintWord || mintWordValue === "AUTO") {
    normalizedMetadata.mintWord = supportWordByIndex(mintOrdinal);
  }
  const statementValue = String(normalizedMetadata.statement || "").trim().toUpperCase();
  if (!normalizedMetadata.statement || statementValue === "AUTO") {
    normalizedMetadata.statement = `SAY NO TO SUICIDE // ${String(
      normalizedMetadata.mintWord
    ).toUpperCase()}`;
  }
  const ownerProfileId = normalizeCollectorAlias(buyerAlias) || "unclaimed";
  const providedCollectorKey = normalizeCollectorKey(collectorKey);
  let issuedCollectorKey = null;
  let issuedBackupSecret = null;
  if (ownerProfileId !== "unclaimed") {
    const profileResult = await query(
      `
      SELECT owner_profile_id, collector_key_hash
      FROM collector_profiles
      WHERE owner_profile_id = $1
    `,
      [ownerProfileId]
    );
    const profile = profileResult.rows[0];
    if (!profile) {
      const firstKey = providedCollectorKey || (randomId() + randomId());
      const firstBackupSecret = randomId() + randomId();
      await query(
        `
        INSERT INTO collector_profiles (owner_profile_id, collector_key_hash, backup_secret_hash)
        VALUES ($1, $2, $3)
      `,
        [ownerProfileId, collectorKeyHash(firstKey), sha256(firstBackupSecret)]
      );
      issuedCollectorKey = firstKey;
      issuedBackupSecret = firstBackupSecret;
    } else {
      if (!providedCollectorKey || profile.collector_key_hash !== collectorKeyHash(providedCollectorKey)) {
        return res.status(401).json({
          error: "Invalid collector key for this alias. Provide the existing collector key."
        });
      }
    }
  }

  const claimSecretHash = sha256(randomId() + randomId());
  const amountZec = Number(process.env.DEFAULT_MINT_AMOUNT_ZEC || process.env.DEFAULT_MINT_AMOUNT_XMR || "0.15");
  const paymentRef = `mint_${mintId.slice(0, 8)}`;
  let paymentAddress = receivingWalletAddress;
  let paymentAccountIndex = null;
  let paymentSubaddressIndex = null;

  try {
    const sub = await createZcashPaymentAddress({ label: paymentRef });
    if (sub?.address) {
      paymentAddress = sub.address;
      paymentAccountIndex = sub.accountIndex;
      paymentSubaddressIndex = sub.addressIndex;
    }
  } catch (error) {
    if (verifyMode === "node_rpc") {
      return res.status(500).json({
        error: `Failed to prepare payment address: ${error.message || "unknown error"}`
      });
    }
  }

  await query(
    `
    INSERT INTO mints (
      id, art_id, amount_xmr, payment_address, payment_account_index, payment_subaddress_index,
      payment_ref, status, content_cid, metadata_json
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9)
  `,
    [
      mintId,
      artId,
      amountZec,
      paymentAddress,
      paymentAccountIndex,
      paymentSubaddressIndex,
      paymentRef,
      contentCid,
      normalizedMetadata
    ]
  );

  await query(
    `
    INSERT INTO ownership_claims (id, mint_id, owner_profile_id, claim_secret_hash)
    VALUES ($1, $2, $3, $4)
  `,
    [randomId(), mintId, ownerProfileId, claimSecretHash]
  );

  const sessionCollectorKey = issuedCollectorKey || providedCollectorKey;
  if (ownerProfileId !== "unclaimed" && sessionCollectorKey) {
    const token = createCollectorSessionToken(ownerProfileId, sessionCollectorKey);
    setCollectorSessionCookie(res, token);
  }

  res.json({
    mintId,
    artId,
    metadata: publicMintMetadata(normalizedMetadata),
    payment: {
      receivingWalletAddress: paymentAddress,
      amountZec,
      accountIndex: paymentAccountIndex,
      subaddressIndex: paymentSubaddressIndex,
      paymentRef,
      note: "Pay exactly this ZEC amount, then submit the transaction hash to confirm mint."
    },
    collector: {
      ownerProfileId,
      collectorKeyIssued: Boolean(issuedCollectorKey),
      collectorKey: issuedCollectorKey,
      backupSecretIssued: Boolean(issuedBackupSecret),
      backupSecret: issuedBackupSecret
    }
  });
});

app.post("/api/mints/:mintId/confirm-tx", async (req, res) => {
  try {
    const { mintId } = req.params;
    const { txHash, submittedBy } = req.body;
    if (!isUuid(mintId)) {
      return res.status(400).json({ error: "Invalid mintId format" });
    }
    if (!txHash || txHash.length < 16) {
      return res.status(400).json({ error: "Invalid tx hash format" });
    }

    const mintResult = await query("SELECT * FROM mints WHERE id = $1", [mintId]);
    const mint = mintResult.rows[0];
    if (!mint) {
      return res.status(404).json({ error: "Mint not found" });
    }
    if (!["pending", "awaiting_review"].includes(mint.status)) {
      return res.status(400).json({ error: `Mint already ${mint.status}` });
    }

    if (verifyMode === "manual") {
      await query(
        `
        INSERT INTO payment_submissions (id, mint_id, tx_hash, status, submitted_by)
        VALUES ($1, $2, $3, 'submitted', $4)
        ON CONFLICT (mint_id, tx_hash)
        DO UPDATE SET submitted_by = EXCLUDED.submitted_by
      `,
        [randomId(), mintId, txHash, submittedBy || "buyer"]
      );

      await query(
        `
        UPDATE mints
        SET status = 'awaiting_review',
            tx_hash = COALESCE(tx_hash, $2),
            updated_at = NOW()
        WHERE id = $1
      `,
        [mintId, txHash]
      );

      return res.json({
        ok: true,
        status: "awaiting_review",
        message: "Payment submitted. Awaiting admin review."
      });
    }

    const verify = await verifyZcashPayment({
      txHash,
      expectedAmountZec: Number(mint.amount_xmr),
      expectedPaymentAddress: mint.payment_address || undefined
    });

    if (!verify.ok) {
      return res.status(400).json({ error: verify.reason || "Payment not verified" });
    }

    const tokenId = `token_${mint.id.slice(0, 8)}`;
    const cert = await issueMintCertificate({
      mintId,
      tokenId,
      txHash,
      artId: mint.art_id,
      metadata: mint.metadata_json,
      verifyModeValue: verifyMode,
      confirmations: verify.confirmations || null,
      blockHeight: verify.blockHeight || null
    });
    const certSig = cert.certSig;

    await query(
      `
      INSERT INTO payment_submissions (
        id, mint_id, tx_hash, status, submitted_by, confirmations, reviewed_at
      ) VALUES ($1, $2, $3, 'verified', $4, $5, NOW())
      ON CONFLICT (mint_id, tx_hash)
      DO UPDATE SET status = 'verified', confirmations = EXCLUDED.confirmations, reviewed_at = NOW()
    `,
      [randomId(), mintId, txHash, submittedBy || "system", verify.confirmations || 0]
    );

    await query(
      `
      UPDATE mints
      SET status = 'paid',
          tx_hash = $2,
          token_id = $3,
          cert_sig = $4,
          minted_at = NOW(),
          updated_at = NOW()
      WHERE id = $1
    `,
      [mintId, txHash, tokenId, certSig]
    );

    return res.json({
      ok: true,
      tokenId,
      publicProof: {
        tokenId,
        txHash,
        certSig
      }
    });
  } catch (error) {
    if (error?.code === "23505") {
      return res.status(409).json({
        error: "Transaction hash already linked to another mint. Use a different tx hash."
      });
    }
    console.error("confirm-tx failed:", error);
    return res.status(500).json({ error: "Failed to confirm transaction" });
  }
});

app.post("/api/admin/mints/:mintId/review-payment", requireAdmin, async (req, res) => {
  const { mintId } = req.params;
  const { approve, txHash, note } = req.body;
  if (!isUuid(mintId)) {
    return res.status(400).json({ error: "Invalid mintId format" });
  }

  const mintResult = await query("SELECT * FROM mints WHERE id = $1", [mintId]);
  const mint = mintResult.rows[0];
  if (!mint) {
    return res.status(404).json({ error: "Mint not found" });
  }
  if (!["pending", "awaiting_review"].includes(mint.status)) {
    return res.status(400).json({ error: `Mint already ${mint.status}` });
  }

  const paymentResult = txHash
    ? await query(
        `
        SELECT * FROM payment_submissions
        WHERE mint_id = $1 AND tx_hash = $2
        ORDER BY created_at DESC
        LIMIT 1
      `,
        [mintId, txHash]
      )
    : await query(
        `
        SELECT * FROM payment_submissions
        WHERE mint_id = $1
        ORDER BY created_at DESC
        LIMIT 1
      `,
        [mintId]
      );

  const payment = paymentResult.rows[0];
  if (!payment) {
    return res.status(404).json({ error: "No payment submission found for this mint" });
  }

  if (!approve) {
    await query(
      `
      UPDATE payment_submissions
      SET status = 'rejected',
          reviewer_note = $2,
          reviewed_at = NOW()
      WHERE id = $1
    `,
      [payment.id, note || "Rejected by admin"]
    );
    await query(
      `
      UPDATE mints
      SET status = 'pending',
          updated_at = NOW()
      WHERE id = $1
    `,
      [mintId]
    );
    return res.json({ ok: true, status: "pending", message: "Payment rejected" });
  }

  const tokenId = `token_${mint.id.slice(0, 8)}`;
  const cert = await issueMintCertificate({
    mintId,
    tokenId,
    txHash: payment.tx_hash,
    artId: mint.art_id,
    metadata: mint.metadata_json,
    verifyModeValue: "manual_admin",
    confirmations: null,
    blockHeight: null
  });
  const certSig = cert.certSig;

  await query(
    `
    UPDATE payment_submissions
    SET status = 'approved',
        reviewer_note = $2,
        reviewed_at = NOW()
    WHERE id = $1
  `,
    [payment.id, note || "Approved by admin"]
  );

  await query(
    `
    UPDATE mints
    SET status = 'paid',
        tx_hash = $2,
        token_id = $3,
        cert_sig = $4,
        minted_at = NOW(),
        updated_at = NOW()
    WHERE id = $1
  `,
    [mintId, payment.tx_hash, tokenId, certSig]
  );

  res.json({
    ok: true,
    status: "paid",
    tokenId,
    publicProof: {
      tokenId,
      txHash: payment.tx_hash,
      certSig
    }
  });
});

app.post("/api/claims/claim", (_req, res) => {
  return res.status(410).json({
    error: "Claim-secret flow removed. Ownership is managed via alias + collector key."
  });
});

app.get("/api/mints/:mintId/status", async (req, res) => {
  const { mintId } = req.params;
  if (!isUuid(mintId)) {
    return res.status(400).json({ error: "Invalid mintId format" });
  }
  const result = await query(
    `
    SELECT
      id, token_id, status, tx_hash, amount_xmr,
      payment_address, payment_account_index, payment_subaddress_index,
      payment_ref, minted_at, created_at
    FROM mints
    WHERE id = $1
  `,
    [mintId]
  );
  const mint = result.rows[0];
  if (!mint) {
    return res.status(404).json({ error: "Mint not found" });
  }
  res.json(mint);
});

app.get("/api/gallery/tokens", async (_req, res) => {
  const result = await query(
    `
    SELECT token_id, art_id, tx_hash, minted_at, metadata_json
    FROM mints
    WHERE status IN ('paid', 'claimed')
      AND token_id IS NOT NULL
    ORDER BY minted_at DESC NULLS LAST, created_at DESC
    LIMIT 500
  `
  );
  const tokens = result.rows.map((row) => ({
    tokenId: row.token_id,
    artId: row.art_id,
    txHash: row.tx_hash,
    mintedAt: row.minted_at,
    metadata: publicMintMetadata(row.metadata_json || {})
  }));
  res.json({ tokens });
});

app.post("/api/admin/tokens/:tokenId/record-transfer", requireAdmin, async (req, res) => {
  const { tokenId } = req.params;
  const { toOwnerProfileId, saleTxHash } = req.body || {};
  const saleAmountZec = req.body?.saleAmountZec ?? req.body?.saleAmountXmr ?? null;

  if (!tokenId || typeof tokenId !== "string") {
    return res.status(400).json({ error: "tokenId is required" });
  }
  if (!toOwnerProfileId || typeof toOwnerProfileId !== "string" || !toOwnerProfileId.trim()) {
    return res.status(400).json({ error: "toOwnerProfileId is required" });
  }

  const mintResult = await query(
    `
    SELECT m.id, m.token_id, m.art_id, m.status, m.metadata_json, oc.owner_profile_id AS current_owner
    FROM mints m
    JOIN ownership_claims oc ON oc.mint_id = m.id
    WHERE m.token_id = $1
  `,
    [tokenId]
  );
  const mint = mintResult.rows[0];
  if (!mint) {
    return res.status(404).json({ error: "Token not found" });
  }

  const fromOwner = mint.current_owner || "unclaimed";
  const toOwner = String(toOwnerProfileId).trim();
  if (fromOwner === toOwner) {
    return res.status(400).json({ error: "toOwnerProfileId must be different from current owner" });
  }

  const idxResult = await query(
    `
    SELECT COALESCE(MAX(transfer_index), 0)::int AS last_idx
    FROM transfer_certificates
    WHERE token_id = $1
  `,
    [tokenId]
  );
  const transferIndex = Number(idxResult.rows[0]?.last_idx || 0) + 1;

  const payload = {
    certVersion: "snts-transfer-cert-v1",
    tokenId,
    mintId: mint.id,
    transferIndex,
    fromOwnerProfileId: fromOwner,
    toOwnerProfileId: toOwner,
    saleTxHash: saleTxHash || null,
    saleAmountZec: saleAmountZec ?? null,
    metadataHash: metadataHash(mint.metadata_json),
    issuedAt: new Date().toISOString()
  };
  const certSig = signPayload(payload, process.env.PLATFORM_SIGNING_KEY || "dev_key");

  await query(
    `
    INSERT INTO transfer_certificates (
      id, mint_id, token_id, transfer_index,
      from_owner_profile_id, to_owner_profile_id,
      sale_tx_hash, sale_amount_xmr,
      cert_version, payload_json, cert_sig
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
  `,
    [
      randomId(),
      mint.id,
      tokenId,
      transferIndex,
      fromOwner,
      toOwner,
      saleTxHash || null,
      saleAmountZec ?? null,
      payload.certVersion,
      payload,
      certSig
    ]
  );

  await query(
    `
    UPDATE ownership_claims
    SET owner_profile_id = $2,
        claimed_at = NOW()
    WHERE mint_id = $1
  `,
    [mint.id, toOwner]
  );

  await query(
    `
    UPDATE mints
    SET status = 'claimed',
        updated_at = NOW()
    WHERE id = $1
  `,
    [mint.id]
  );

  return res.json({
    ok: true,
    tokenId,
    transferCertificate: {
      certVersion: payload.certVersion,
      transferIndex,
      fromOwnerProfileId: fromOwner,
      toOwnerProfileId: toOwner,
      saleTxHash: saleTxHash || null,
      saleAmountZec: saleAmountZec ?? null,
      certSig
    }
  });
});

app.get("/api/tokens/:tokenId/certificates", async (req, res) => {
  const { tokenId } = req.params;
  const mintResult = await query(
    `
    SELECT id AS mint_id, token_id, art_id
    FROM mints
    WHERE token_id = $1
  `,
    [tokenId]
  );
  const mint = mintResult.rows[0];
  if (!mint) {
    return res.status(404).json({ error: "Token not found" });
  }

  const mintCertResult = await query(
    `
    SELECT cert_version, tx_hash, block_height, confirmations, verify_mode, payload_json, cert_sig, issued_at
    FROM mint_certificates
    WHERE token_id = $1
    LIMIT 1
  `,
    [tokenId]
  );

  const transferCertsResult = await query(
    `
    SELECT transfer_index, from_owner_profile_id, to_owner_profile_id, sale_tx_hash, sale_amount_xmr,
           cert_version, payload_json, cert_sig, created_at
    FROM transfer_certificates
    WHERE token_id = $1
    ORDER BY transfer_index ASC
  `,
    [tokenId]
  );

  return res.json({
    tokenId: mint.token_id,
    artId: mint.art_id,
    mintCertificate: mintCertResult.rows[0] || null,
    transferCertificates: transferCertsResult.rows
  });
});

app.get("/api/owners/:ownerProfileId/tokens", (_req, res) => {
  res.status(410).json({
    error: "Deprecated endpoint. Use POST /api/collector/tokens with ownerProfileId + collectorKey."
  });
});

app.get("/api/tokens/:tokenId/proof", async (req, res) => {
  const { tokenId } = req.params;
  const result = await query(
    `
    SELECT token_id, tx_hash, art_id, cert_sig, minted_at, metadata_json
    FROM mints
    WHERE token_id = $1
  `,
    [tokenId]
  );

  const token = result.rows[0];
  if (!token) {
    return res.status(404).json({ error: "Token not found" });
  }

  res.json({
    tokenId: token.token_id,
    txHash: token.tx_hash,
    artId: token.art_id,
    metadata: token.metadata_json,
    certSig: token.cert_sig,
    mintedAt: token.minted_at
  });
});

app.get("/token/:tokenId", (req, res) => {
  res.sendFile(path.join(__dirname, "..", "public", "token.html"));
});

const publicPageRoutes = {
  "/": "index.html",
  "/mint": "mint.html",
  "/gallery": "gallery.html",
  "/marketplace": "marketplace.html",
  "/collection": "my-collection.html",
  "/admin": "admin.html",
  "/admin/reviews": "admin-reviews.html"
};

const legacyPageRedirects = {
  "/index.html": "/",
  "/mint.html": "/mint",
  "/gallery.html": "/gallery",
  "/marketplace.html": "/marketplace",
  "/my-collection.html": "/collection",
  "/admin.html": "/admin",
  "/admin-reviews.html": "/admin/reviews"
};

for (const [legacyPath, canonicalPath] of Object.entries(legacyPageRedirects)) {
  app.get(legacyPath, (_req, res) => {
    res.redirect(302, canonicalPath);
  });
}

for (const [routePath, fileName] of Object.entries(publicPageRoutes)) {
  app.get(routePath, (_req, res) => {
    res.sendFile(path.join(__dirname, "..", "public", fileName));
  });
}

const port = Number(process.env.PORT || 3000);
app.listen(port, () => {
  console.log(`Server running on http://localhost:${port}`);
});
