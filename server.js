import crypto from "node:crypto";
import cookieParser from "cookie-parser";
import cors from "cors";
import dotenv from "dotenv";
import express from "express";

dotenv.config();

const {
  PORT = 3000,
  APP_BASE_URL,
  FRONTEND_URL,
  META_GRAPH_VERSION = "v26.0",
  META_APP_ID,
  META_APP_SECRET,
  META_REDIRECT_URI,
  META_VERIFY_TOKEN,
  TOKEN_ENCRYPTION_KEY,
} = process.env;

if (!META_APP_ID || !META_APP_SECRET || !META_REDIRECT_URI) {
  console.error("Missing required META_APP_ID, META_APP_SECRET, or META_REDIRECT_URI.");
  process.exit(1);
}

const encKey = TOKEN_ENCRYPTION_KEY
  ? Buffer.from(TOKEN_ENCRYPTION_KEY, "hex")
  : crypto.createHash("sha256").update(META_APP_SECRET).digest();

// In-memory stores for MVP testing (swap for Postgres/Supabase in production)
const oauthStates = new Map(); // state -> { createdAt }
const loginSessions = new Map(); // sessionId -> { fbUserId, fbUserName, longLivedUserToken, pages, createdAt }
const connectedPages = new Map(); // pageId -> { pageId, pageName, encryptedToken, subscribedFields, connectedAt }
const recentDebugHits = [];
const recentMetaHits = [];

const GRAPH_BASE = `https://graph.facebook.com/${META_GRAPH_VERSION}`;

function appSecretProof(token) {
  return crypto.createHmac("sha256", META_APP_SECRET).update(token).digest("hex");
}

function encryptToken(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encKey, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

function decryptToken(payload) {
  const [ivHex, tagHex, dataHex] = payload.split(":");
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encKey,
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return Buffer.concat([
    decipher.update(Buffer.from(dataHex, "hex")),
    decipher.final(),
  ]).toString("utf8");
}

async function graphGet(path, params = {}) {
  const url = new URL(`${GRAPH_BASE}${path}`);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  }
  const res = await fetch(url);
  const data = await res.json();
  if (!res.ok || data.error) {
    throw new Error(data.error?.message || `Graph GET failed (${res.status})`);
  }
  return data;
}

async function graphPost(path, params = {}) {
  const url = new URL(`${GRAPH_BASE}${path}`);
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) body.set(k, String(v));
  }
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  const data = await res.json();
  if (!res.ok || data.error) {
    throw new Error(data.error?.message || `Graph POST failed (${res.status})`);
  }
  return data;
}

async function graphDelete(path, params = {}) {
  const url = new URL(`${GRAPH_BASE}${path}`);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
  }
  const res = await fetch(url, { method: "DELETE" });
  const data = await res.json();
  if (!res.ok || data.error) {
    throw new Error(data.error?.message || `Graph DELETE failed (${res.status})`);
  }
  return data;
}

const app = express();
app.use(cors({ origin: FRONTEND_URL || true, credentials: true }));
app.use(cookieParser());

// Preserve raw body for Meta webhook HMAC signature verification
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

app.get("/health", (_req, res) => {
  res.json({ status: "ok", graphVersion: META_GRAPH_VERSION });
});

// 1. Start Facebook OAuth for Page owners
app.get("/auth/facebook/login", (_req, res) => {
  const state = crypto.randomBytes(24).toString("hex");
  oauthStates.set(state, { createdAt: Date.now() });

  const scopes = [
    "pages_show_list",
    "pages_manage_metadata",
    "pages_messaging",
  ].join(",");

  const authUrl = new URL(`https://www.facebook.com/${META_GRAPH_VERSION}/dialog/oauth`);
  authUrl.searchParams.set("client_id", META_APP_ID);
  authUrl.searchParams.set("redirect_uri", META_REDIRECT_URI);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("scope", scopes);
  authUrl.searchParams.set("response_type", "code");

  res.redirect(authUrl.toString());
});

// 2. OAuth Callback -> Exchange code -> Long-Lived User Token -> Fetch Managed Pages
app.get("/auth/facebook/callback", async (req, res) => {
  try {
    const { code, state, error, error_description } = req.query;

    if (error) {
      return res.status(400).json({ error, error_description });
    }
    if (!code || !state || !oauthStates.has(state)) {
      return res.status(400).json({ error: "Invalid or expired OAuth state." });
    }
    oauthStates.delete(state);

    // Short-lived user access token
    const shortTokenData = await graphGet("/oauth/access_token", {
      client_id: META_APP_ID,
      client_secret: META_APP_SECRET,
      redirect_uri: META_REDIRECT_URI,
      code,
    });

    // Exchange for 60-day long-lived user access token
    const longTokenData = await graphGet("/oauth/access_token", {
      grant_type: "fb_exchange_token",
      client_id: META_APP_ID,
      client_secret: META_APP_SECRET,
      fb_exchange_token: shortTokenData.access_token,
    });

    const userToken = longTokenData.access_token;
    const proof = appSecretProof(userToken);

    const me = await graphGet("/me", {
      fields: "id,name",
      access_token: userToken,
      appsecret_proof: proof,
    });

    const accountsRes = await graphGet("/me/accounts", {
      fields: "id,name,access_token,tasks,category,picture{url}",
      access_token: userToken,
      appsecret_proof: proof,
    });

    const manageablePages = (accountsRes.data || []).filter(
      (page) =>
        Array.isArray(page.tasks) &&
        (page.tasks.includes("MANAGE") || page.tasks.includes("MODERATE"))
    );

    const sessionId = crypto.randomBytes(32).toString("hex");
    loginSessions.set(sessionId, {
      fbUserId: me.id,
      fbUserName: me.name,
      longLivedUserToken: userToken,
      pages: manageablePages,
      createdAt: Date.now(),
    });

    const isHttps =
      (APP_BASE_URL || "").startsWith("https://") ||
      req.headers["x-forwarded-proto"] === "https";

    res.cookie("cc_session", sessionId, {
      httpOnly: true,
      sameSite: isHttps ? "none" : "lax",
      secure: isHttps,
      maxAge: 1000 * 60 * 60 * 24,
    });

    if (FRONTEND_URL) {
      return res.redirect(`${FRONTEND_URL}/select-page?connected=1`);
    }

    return res.redirect("/connect");
  } catch (err) {
    console.error("OAuth callback error:", err);
    return res.status(500).json({ error: err.message });
  }
});

// 3. List pages the authenticated user can manage
app.get("/api/facebook/pages", (req, res) => {
  res.set("Cache-Control", "no-store");
  const session = loginSessions.get(req.cookies?.cc_session);
  if (!session) {
    return res.status(401).json({ error: "Not authenticated. Visit /auth/facebook/login first." });
  }

  const safePages = session.pages.map((p) => ({
    id: p.id,
    name: p.name,
    category: p.category,
    tasks: p.tasks,
    pictureUrl: p.picture?.data?.url || null,
    isConnected: connectedPages.has(p.id),
  }));

  return res.json({
    user: { id: session.fbUserId, name: session.fbUserName },
    pages: safePages,
  });
});

// Disconnect a page and unsubscribe webhook
app.post("/api/facebook/pages/disconnect", async (req, res) => {
  try {
    const pageId = String((req.body && req.body.pageId) || "").trim();
    if (!pageId) {
      return res.status(400).json({ error: "pageId is required" });
    }

    const connectedEntry = connectedPages.get(pageId);
    if (connectedEntry && connectedEntry.encryptedToken) {
      const pageToken = decryptToken(connectedEntry.encryptedToken);
      await graphDelete(`/${pageId}/subscribed_apps`, {
        access_token: pageToken,
        appsecret_proof: appSecretProof(pageToken),
      });
    }

    connectedPages.delete(pageId);
    res.set("Cache-Control", "no-store");
    return res.json({ ok: true, pageId, disconnected: true });
  } catch (err) {
    console.error("Page disconnect error:", err);
    return res.status(500).json({ error: err.message });
  }
});

// 4. Select one or more pages -> Save encrypted token -> Subscribe webhook
app.post("/api/facebook/pages/select", async (req, res) => {
  try {
    const session = loginSessions.get(req.cookies?.cc_session);
    if (!session) {
      return res.status(401).json({ error: "Not authenticated. Visit /auth/facebook/login first." });
    }

    const { pageIds } = req.body;
    if (!Array.isArray(pageIds) || pageIds.length === 0) {
      return res.status(400).json({ error: "Provide a non-empty array of pageIds." });
    }

    const results = [];
    for (const pageId of pageIds) {
      const targetPage = session.pages.find((p) => String(p.id) === String(pageId));
      if (!targetPage || !targetPage.access_token) {
        results.push({ pageId, ok: false, error: "Page not found in user's managed pages or missing token." });
        continue;
      }

      const pageToken = targetPage.access_token;
      const fields = "messages,messaging_postbacks";

      await graphPost(`/${targetPage.id}/subscribed_apps`, {
        subscribed_fields: fields,
        access_token: pageToken,
        appsecret_proof: appSecretProof(pageToken),
      });

      connectedPages.set(targetPage.id, {
        pageId: targetPage.id,
        pageName: targetPage.name,
        encryptedToken: encryptToken(pageToken),
        subscribedFields: fields.split(","),
        connectedAt: new Date().toISOString(),
      });

      console.log(`[Connect] Subscribed and stored Page ${targetPage.id} (${targetPage.name})`);

      results.push({
        pageId: targetPage.id,
        pageName: targetPage.name,
        ok: true,
        subscribedFields: fields.split(","),
      });
    }

    return res.json({ results });
  } catch (err) {
    console.error("Page selection error:", err);
    return res.status(500).json({ error: err.message });
  }
});

// 5. Inspect currently connected pages
app.get("/api/facebook/connected-pages", (_req, res) => {
  const list = Array.from(connectedPages.values()).map(
    ({ encryptedToken, ...rest }) => rest
  );
  return res.json({ pages: list });
});

// 6. Webhook Verification (GET)
app.get("/webhooks/meta", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === META_VERIFY_TOKEN) {
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

app.post("/webhooks/debug-log", (req, res) => {
  const hit = {
    receivedAt: new Date().toISOString(),
    headers: {
      contentType: req.get("content-type") || null,
      signature: req.get("x-hub-signature-256") || null,
      userAgent: req.get("user-agent") || null,
    },
    body: req.body,
  };

  recentDebugHits.unshift(hit);
  if (recentDebugHits.length > 20) {
    recentDebugHits.pop();
  }

  console.log("[DEBUG WEBHOOK HIT]", JSON.stringify(hit));
  return res.status(200).json({ ok: true, count: recentDebugHits.length, hit });
});

app.get("/webhooks/debug-log", (_req, res) => {
  res.set("Cache-Control", "no-store");
  return res.json({ hits: recentDebugHits });
});

app.get("/webhooks/meta/recent", (_req, res) => {
  res.set("Cache-Control", "no-store");
  return res.json({ hits: recentMetaHits });
});

// 7. Webhook Event Receiver (POST) — rewritten for reliable logging & inspection
app.post("/webhooks/meta", (req, res) => {
  const signatureHeader = req.get("x-hub-signature-256") || "";
  const rawBuf = req.rawBody || Buffer.from(JSON.stringify(req.body || {}));

  let signatureValid = false;
  if (META_APP_SECRET && signatureHeader) {
    const expectedSig =
      "sha256=" +
      crypto.createHmac("sha256", META_APP_SECRET).update(rawBuf).digest("hex");
    const sigBuf = Buffer.from(signatureHeader);
    const expBuf = Buffer.from(expectedSig);
    signatureValid =
      sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);
  }

  const hitRecord = {
    receivedAt: new Date().toISOString(),
    signatureValid,
    hasSignature: Boolean(signatureHeader),
    object: req.body?.object || null,
    entryIds: Array.isArray(req.body?.entry)
      ? req.body.entry.map((e) => String(e.id))
      : [],
    connectedPageIds: [...connectedPages.keys()],
    payload: req.body,
  };

  recentMetaHits.unshift(hitRecord);
  if (recentMetaHits.length > 25) {
    recentMetaHits.pop();
  }

  console.log("[META-WEBHOOK-REWRITE]", JSON.stringify(hitRecord));
  process.stderr.write(`[META-WEBHOOK-REWRITE-ERR] ${JSON.stringify(hitRecord)}\n`);

  if (!signatureValid) {
    console.warn("[META-WEBHOOK-REWRITE] Rejected: invalid or missing signature");
    return res.status(401).json({ ok: false, error: "Invalid signature" });
  }

  // Acknowledge Meta immediately so retries are avoided
  res.status(200).send("OK");

  if (req.body?.object !== "page") {
    console.warn("[META-WEBHOOK-REWRITE] Ignored non-page object:", req.body?.object);
    return;
  }

  for (const entry of req.body.entry || []) {
    const pageId = String(entry.id);
    const pageRecord = connectedPages.get(pageId);
    const messagingEvents = entry.messaging || [];
    const standbyEvents = entry.standby || [];

    if (!messagingEvents.length && standbyEvents.length) {
      console.log(
        `[META-EVENT] page=${pageId} connected=${Boolean(pageRecord)} standbyEvents=${standbyEvents.length}`
      );
      continue;
    }

    for (const event of messagingEvents) {
      const senderPsid = event.sender?.id || null;
      const recipientId = event.recipient?.id || null;
      const eventType = event.message
        ? event.message.is_echo
          ? "message_echo"
          : "message"
        : event.postback
          ? "postback"
          : event.delivery
            ? "delivery"
            : event.read
              ? "read"
              : "other";
      const text =
        event.message?.text ||
        event.postback?.payload ||
        event.postback?.title ||
        null;

      console.log(
        `[META-EVENT] page=${pageId} connected=${Boolean(pageRecord)} type=${eventType} from=${senderPsid} to=${recipientId} text=${JSON.stringify(text)}`
      );
    }
  }
});

app.get("/", (_req, res) => {
  res.redirect("/connect");
});

// Built-in Page Selection UI (same-origin, zero CORS/CSP issues)
app.get("/connect", (_req, res) => {
  res.type("html").send(`<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>ChatCredit — Connect Facebook Page</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 640px; margin: 40px auto; padding: 0 16px; color: #111; }
    .btn { display: inline-block; padding: 10px 16px; background: #1877f2; color: #fff; text-decoration: none; border-radius: 6px; border: 0; cursor: pointer; font-weight: 600; }
    .btn-danger { background: #c62828; }
    .actions { display: flex; gap: 8px; }
    .card { border: 1px solid #ddd; border-radius: 8px; padding: 12px 16px; margin: 12px 0; display: flex; justify-content: space-between; align-items: center; }
    pre { background: #f6f8fa; padding: 12px; border-radius: 6px; overflow-x: auto; }
  </style>
</head>
<body>
  <h2>ChatCredit — Facebook Page Connector</h2>
  <p><a class="btn" href="/auth/facebook/login">1. Login with Facebook</a></p>
  <div id="pages">Loading managed pages...</div>
  <pre id="out"></pre>
  <script>
    async function loadPages() {
      const container = document.getElementById("pages");
      const res = await fetch("/api/facebook/pages", {
        credentials: "include",
        cache: "no-store"
      });
      const data = await res.json();
      if (!res.ok) {
        container.innerHTML = "<p>Not logged in yet. Click <b>Login with Facebook</b> above.</p>";
        return;
      }
      if (!data.pages || !data.pages.length) {
        container.innerHTML = "<p>No manageable Facebook Pages found for this account.</p>";
        return;
      }

      container.innerHTML = "<h3>2. Select a Page to Connect</h3>";
      data.pages.forEach(function (p) {
        const card = document.createElement("div");
        card.className = "card";

        const info = document.createElement("div");
        info.innerHTML =
          "<strong>" + p.name + "</strong><br>" +
          "<small>ID: " + p.id + " • " + (p.isConnected ? "Connected" : "Not connected") + "</small>";

        const actions = document.createElement("div");
        actions.className = "actions";

        if (p.isConnected) {
          const disconnectBtn = document.createElement("button");
          disconnectBtn.className = "btn btn-danger";
          disconnectBtn.textContent = "Disconnect";
          disconnectBtn.addEventListener("click", function () {
            disconnectPage(p.id);
          });
          actions.appendChild(disconnectBtn);
        } else {
          const connectBtn = document.createElement("button");
          connectBtn.className = "btn";
          connectBtn.textContent = "Connect Page";
          connectBtn.addEventListener("click", function () {
            connectPage(p.id);
          });
          actions.appendChild(connectBtn);
        }

        card.appendChild(info);
        card.appendChild(actions);
        container.appendChild(card);
      });
    }

    async function connectPage(pageId) {
      const out = document.getElementById("out");
      out.textContent = "Subscribing webhook...";
      const res = await fetch("/api/facebook/pages/select", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ pageIds: [pageId] })
      });
      out.textContent = JSON.stringify(await res.json(), null, 2);
      await loadPages();
    }

    async function disconnectPage(pageId) {
      const out = document.getElementById("out");
      out.textContent = "Disconnecting page...";
      const res = await fetch("/api/facebook/pages/disconnect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ pageId: pageId })
      });
      out.textContent = JSON.stringify(await res.json(), null, 2);
      await loadPages();
    }

    loadPages();
  </script>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log(`ChatCredit backend running on port ${PORT}`);
});