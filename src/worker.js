/**
 * FIAB review endpoint.
 *
 * The storefront cannot write metaobjects — those mutations exist only in the
 * Admin API — so this sits between the PDP form in
 * `theme-live/sections/fiab-pdp-reviews.liquid` and the store, holding the one
 * credential a browser must never see.
 *
 * It speaks the contract documented above that section's <form>:
 *
 *   GET  ?product_id=…   eligibility, asked when the form opens
 *   POST { product_id, product_handle, rating, name, body, opened_at, website }
 *        as JSON, or as multipart/form-data with an optional `image` file
 *
 *   200 { ok: true }
 *   403 { ok: false, code: "not_logged_in" | "not_verified_buyer" | "already_reviewed" }
 *   422 { ok: false, code: "invalid", field: "rating" | "name" | "body" | "image" }
 *   429 { ok: false, code: "rate_limited" }
 *   502 { ok: false, code: "upload_failed" }
 *
 * Two deployment shapes, same code. Today it answers on its own workers.dev URL
 * cross-origin, which means it has NO proof of who is submitting — see
 * REQUIRE_VERIFIED_BUYER in the README before opening the store to traffic. Set
 * PROXY_SECRET and mount it as a Shopify app proxy and the same handler starts
 * verifying Shopify's signature and reading `logged_in_customer_id` instead.
 */

const REVIEW_TYPE = 'review';
const REVIEWS_NAMESPACE = 'custom';
const REVIEWS_KEY = 'reviews';

const BODY_MIN = 20;
const BODY_MAX = 1000;
const NAME_MAX = 60;

/* The form says 5 MB too; this is the copy that holds. */
const IMAGE_MAX = 5 * 1024 * 1024;
const REVIEW_IMAGE_KEY = 'image';

/* A form filled faster than this was not read; one held open longer than this
   is a stale tab, and its `opened_at` says nothing useful either way. */
const MIN_FILL_MS = 3000;
const MAX_FILL_MS = 2 * 60 * 60 * 1000;

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors });
    }

    /* An Origin the shop does not own gets nothing. This stops other sites
       using the endpoint from a browser; it is not a defence against anything
       holding a shell, which is what the app proxy signature is for. */
    if (!originAllowed(request, env)) {
      return reply(403, { ok: false, code: 'forbidden_origin' }, cors);
    }

    let identity;
    try {
      identity = await resolveIdentity(request, env);
    } catch (err) {
      return reply(403, { ok: false, code: 'bad_signature' }, cors);
    }

    if (request.method === 'GET') {
      return handleEligibility(request, env, identity, cors);
    }
    if (request.method === 'POST') {
      return handleSubmission(request, env, identity, cors);
    }
    return reply(405, { ok: false, code: 'method_not_allowed' }, cors);
  },
};

/* ------------------------------------------------------------------ identity */

/**
 * Where the shopper comes from depends on how this is mounted. Behind an app
 * proxy Shopify signs the query string and appends `logged_in_customer_id`,
 * which is the only identity a theme cannot forge. On a bare workers.dev URL
 * there is no such claim to read, and pretending otherwise would be worse than
 * admitting it — so `customerId` is simply null and the buyer check, if it is
 * switched on, refuses everything.
 */
async function resolveIdentity(request, env) {
  if (!env.PROXY_SECRET) {
    return { customerId: null, signed: false };
  }

  const url = new URL(request.url);
  const params = [...url.searchParams.entries()].filter(([k]) => k !== 'signature');
  const signature = url.searchParams.get('signature') || '';

  /* Shopify's scheme: drop `signature`, sort the rest as `key=value`, join with
     nothing at all, HMAC-SHA256 with the app secret. */
  const message = params
    .map(([k, v]) => `${k}=${v}`)
    .sort()
    .join('');

  if (!(await verifyHmac(env.PROXY_SECRET, message, signature))) {
    throw new Error('signature mismatch');
  }

  const id = url.searchParams.get('logged_in_customer_id');
  return { customerId: id ? `gid://shopify/Customer/${id}` : null, signed: true };
}

async function verifyHmac(secret, message, hex) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  const expected = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, '0')).join('');

  /* Constant time: a length-sensitive early return leaks the prefix. */
  if (expected.length !== hex.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ hex.charCodeAt(i);
  return diff === 0;
}

/* --------------------------------------------------------------- eligibility */

async function handleEligibility(request, env, identity, cors) {
  const productId = new URL(request.url).searchParams.get('product_id');
  if (!productId) return reply(422, { ok: false, code: 'invalid', field: 'product_id' }, cors);

  const gate = await checkGate(env, identity, productGid(productId));
  return gate ? reply(403, { ok: false, code: gate }, cors) : reply(200, { ok: true }, cors);
}

/**
 * Returns an error code, or null when the shopper may write. With
 * REQUIRE_VERIFIED_BUYER off this is a no-op, which is the whole point of the
 * flag — the store has orders nobody has placed yet, and a gate that refuses
 * everyone cannot be tested.
 */
async function checkGate(env, identity, productGid) {
  if (!truthy(env.REQUIRE_VERIFIED_BUYER)) return null;
  if (!identity.customerId) return 'not_logged_in';

  const data = await admin(
    env,
    `query($customerId: ID!) {
      customer(id: $customerId) {
        orders(first: 50, query: "financial_status:paid") {
          nodes { lineItems(first: 50) { nodes { product { id } } } }
        }
      }
    }`,
    { customerId: identity.customerId }
  );

  const orders = data.customer?.orders?.nodes || [];
  const bought = orders.some((o) =>
    (o.lineItems?.nodes || []).some((li) => li.product?.id === productGid)
  );
  if (!bought) return 'not_verified_buyer';

  /* One review per customer per product. Cheap here because the product's list
     is short and already fetched on the write path anyway. */
  const already = await hasReviewed(env, identity.customerId, productGid);
  return already ? 'already_reviewed' : null;
}

/**
 * Dedup needs somewhere to record who wrote what, and it must not be the
 * published entry — `review` is PUBLIC_READ, so a customer id stored on it
 * would be readable by anyone with a Storefront token. It lives on the customer
 * instead, in a metafield with no storefront access.
 */
async function hasReviewed(env, customerId, productGid) {
  const data = await admin(
    env,
    `query($id: ID!) {
      customer(id: $id) {
        reviewed: metafield(namespace: "custom", key: "reviewed_products") { jsonValue }
      }
    }`,
    { id: customerId }
  );
  const list = data.customer?.reviewed?.jsonValue || [];
  return Array.isArray(list) && list.includes(productGid);
}

/* ---------------------------------------------------------------- submission */

async function handleSubmission(request, env, identity, cors) {
  let payload;
  try {
    payload = await readPayload(request);
  } catch (err) {
    return reply(422, { ok: false, code: 'invalid', field: 'body' }, cors);
  }

  /* Honeypot and clock first: they cost nothing and a bot fails them before any
     of the store's rate limit gets spent. Both are silent — a caught bot is
     told the same thing a success is, so it learns nothing to adapt to. */
  if (payload.website) return reply(200, { ok: true }, cors);

  const openedAt = Number(payload.opened_at) || 0;
  const elapsed = Date.now() - openedAt;
  if (!openedAt || elapsed < MIN_FILL_MS || elapsed > MAX_FILL_MS) {
    return reply(200, { ok: true }, cors);
  }

  const rating = Number(payload.rating);
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return reply(422, { ok: false, code: 'invalid', field: 'rating' }, cors);
  }

  const name = clean(payload.name).slice(0, NAME_MAX);
  if (!name) return reply(422, { ok: false, code: 'invalid', field: 'name' }, cors);

  const body = clean(payload.body);
  if (body.length < BODY_MIN || body.length > BODY_MAX) {
    return reply(422, { ok: false, code: 'invalid', field: 'body' }, cors);
  }

  if (!payload.product_id) {
    return reply(422, { ok: false, code: 'invalid', field: 'product_id' }, cors);
  }
  const owner = productGid(payload.product_id);

  /* Checked before anything is spent on the store, and by its bytes rather
     than the type the browser declared, which the sender chooses. */
  let image = null;
  if (payload.image) {
    image = await sniffImage(payload.image);
    if (!image) return reply(422, { ok: false, code: 'invalid', field: 'image' }, cors);
  }

  const limited = await rateLimited(request, env);
  if (limited) return reply(429, { ok: false, code: 'rate_limited' }, cors);

  const gate = await checkGate(env, identity, owner);
  if (gate) return reply(403, { ok: false, code: gate }, cors);

  /* `score` is written as free text to match the four entries already on the
     store ("4/5") and what `snippets/fiab-review-row.liquid` renders. The
     definition has no integer field yet, so the number the form collected is
     only recoverable from this string — add `rating` to the metaobject when an
     average is wanted. */
  const fields = [
    { key: 'name', value: name },
    { key: 'score', value: `${rating}/5` },
    { key: 'body', value: body },
  ];

  /* A failed upload fails the submission: the shopper chose to attach it, so
     quietly saving the review without it would be the wrong surprise. */
  let fileId = null;
  if (image) {
    fileId = await uploadImage(env, image, `Review image from ${name}`);
    if (!fileId) return reply(502, { ok: false, code: 'upload_failed' }, cors);
  }

  let created = await createReview(env, fields, fileId);
  let errors = created.metaobjectCreate?.userErrors || [];

  /* Until the `review` definition gains its `image` field, Shopify rejects the
     whole entry over it. The review is worth more than the picture, so it goes
     in without one and the orphaned file is logged for whoever adds the field. */
  if (fileId && errors.some((e) => (e.field || []).includes(REVIEW_IMAGE_KEY) || /image/i.test(e.message || ''))) {
    console.log(`review saved without its image: no "${REVIEW_IMAGE_KEY}" field on the definition. Orphaned file ${fileId}`, JSON.stringify(errors));
    created = await createReview(env, fields, null);
    errors = created.metaobjectCreate?.userErrors || [];
  }

  if (errors.length) {
    console.log('metaobjectCreate rejected', JSON.stringify(errors));
    return reply(422, { ok: false, code: 'invalid', field: errors[0].field?.join('.') }, cors);
  }

  const entryId = created.metaobjectCreate.metaobject.id;

  /* Appended in BOTH modes, on purpose. A DRAFT entry sitting in the list is
     invisible on the storefront — verified on this store, because Shopify's
     docs never state it — so the publish status can carry the whole moderation
     decision. That is what makes approving a review one click on the entry
     rather than a status change here and a metafield edit over on the product.

     Deliberately not fatal. The entry exists whatever happens next, so a failed
     append is a review waiting in Admin rather than a lost one, and telling the
     shopper their review bounced would be untrue. It is logged. */
  await appendToProduct(env, owner, entryId);

  /* Recorded whichever mode we are in: without this, the one-per-product rule
     would only apply to published reviews and a moderated queue could be filled
     with a hundred drafts by the same person. */
  if (identity.customerId) await recordReviewed(env, identity.customerId, owner);

  return reply(200, { ok: true }, cors);
}

function createReview(env, fields, fileId) {
  return admin(
    env,
    `mutation($metaobject: MetaobjectCreateInput!) {
      metaobjectCreate(metaobject: $metaobject) {
        metaobject { id }
        userErrors { field message code }
      }
    }`,
    {
      metaobject: {
        type: REVIEW_TYPE,
        capabilities: { publishable: { status: truthy(env.AUTO_PUBLISH) ? 'ACTIVE' : 'DRAFT' } },
        fields: fileId ? fields.concat({ key: REVIEW_IMAGE_KEY, value: fileId }) : fields,
      },
    }
  );
}

const appendToProduct = (env, owner, entryId) =>
  appendToList(env, {
    rootField: 'product',
    ownerId: owner,
    namespace: REVIEWS_NAMESPACE,
    key: REVIEWS_KEY,
    type: 'list.metaobject_reference',
    addition: entryId,
  });

const recordReviewed = (env, customerId, productGid) =>
  appendToList(env, {
    rootField: 'customer',
    ownerId: customerId,
    namespace: 'custom',
    key: 'reviewed_products',
    type: 'list.product_reference',
    addition: productGid,
  });

/**
 * Read-modify-write, because a list metafield can only ever be set whole —
 * there is no append. That leaves a window where a second submission reads the
 * same list and overwrites the first, so the read also takes the metafield's
 * `compareDigest` and hands it back on the write: Shopify then rejects the set
 * with STALE_OBJECT rather than silently dropping a review, and one retry picks
 * up whatever landed in between.
 *
 * The digest is omitted when the metafield does not exist yet — there is no
 * previous value to compare against, which is the case for every product but
 * Cellular Activator right now.
 */
async function appendToList(env, { rootField, ownerId, namespace, key, type, addition }) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const current = await admin(
      env,
      `query($id: ID!) {
        ${rootField}(id: $id) {
          mf: metafield(namespace: "${namespace}", key: "${key}") { jsonValue compareDigest }
        }
      }`,
      { id: ownerId }
    );

    const mf = current[rootField]?.mf;
    const list = Array.isArray(mf?.jsonValue) ? mf.jsonValue : [];
    if (list.includes(addition)) return true;

    const input = {
      ownerId,
      namespace,
      key,
      type,
      value: JSON.stringify(list.concat(addition)),
    };
    if (mf?.compareDigest) input.compareDigest = mf.compareDigest;

    const set = await admin(
      env,
      `mutation($metafields: [MetafieldsSetInput!]!) {
        metafieldsSet(metafields: $metafields) {
          userErrors { field message code }
        }
      }`,
      { metafields: [input] }
    );

    const errors = set.metafieldsSet?.userErrors || [];
    if (!errors.length) return true;

    /* Anything other than a lost race will fail again identically. */
    if (!errors.some((e) => e.code === 'STALE_OBJECT')) {
      console.log(`metafieldsSet rejected on ${namespace}.${key}`, JSON.stringify(errors));
      return false;
    }
  }

  console.log(`metafieldsSet lost the race twice on ${namespace}.${key} for ${ownerId}`);
  return false;
}

/* -------------------------------------------------------------------- images */

/**
 * The form posts multipart when it carries a file; JSON is still accepted so a
 * cached copy of the older theme script keeps working.
 */
async function readPayload(request) {
  const type = request.headers.get('Content-Type') || '';
  if (!type.includes('multipart/form-data')) return request.json();

  const form = await request.formData();
  const payload = {};
  for (const [k, v] of form.entries()) {
    if (k === 'image') {
      if (typeof v !== 'string' && v.size > 0) payload.image = v;
    } else {
      payload[k] = v;
    }
  }
  return payload;
}

/**
 * Returns { bytes, mime, ext } for a JPEG, PNG or WebP under IMAGE_MAX, else
 * null. Read from the magic numbers: a renamed executable claims image/png as
 * readily as a photo does.
 */
async function sniffImage(file) {
  if (!file || typeof file.arrayBuffer !== 'function') return null;
  if (file.size > IMAGE_MAX) return null;

  const bytes = new Uint8Array(await file.arrayBuffer());
  const at = (i, ...seq) => seq.every((b, j) => bytes[i + j] === b);

  if (at(0, 0xff, 0xd8, 0xff)) return { bytes, mime: 'image/jpeg', ext: 'jpg' };
  if (at(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return { bytes, mime: 'image/png', ext: 'png' };
  if (at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50)) return { bytes, mime: 'image/webp', ext: 'webp' };
  return null;
}

/**
 * Shopify's three-step upload: ask for a staged target, POST the bytes to it,
 * then turn the staged resource into a file in Content → Files. Returns the
 * MediaImage id a file_reference field takes, or null. Needs `write_files`.
 *
 * Files are processed asynchronously, so the image may have no URL for a few
 * seconds — irrelevant here, since the review starts life as a draft. The
 * filename is ours, never the shopper's.
 */
async function uploadImage(env, image, alt) {
  try {
    const filename = `review-${Date.now()}-${crypto.randomUUID().slice(0, 8)}.${image.ext}`;

    const staged = await admin(
      env,
      `mutation($input: [StagedUploadInput!]!) {
        stagedUploadsCreate(input: $input) {
          stagedTargets { url resourceUrl parameters { name value } }
          userErrors { field message }
        }
      }`,
      {
        input: [{
          resource: 'IMAGE',
          filename,
          mimeType: image.mime,
          httpMethod: 'POST',
          fileSize: String(image.bytes.length),
        }],
      }
    );

    const target = staged.stagedUploadsCreate?.stagedTargets?.[0];
    const stageErrors = staged.stagedUploadsCreate?.userErrors || [];
    if (stageErrors.length || !target?.url) {
      console.log('stagedUploadsCreate rejected', JSON.stringify(stageErrors));
      return null;
    }

    /* Signed parameters first, file last — the storage host reads the policy
       before it will accept the body. */
    const form = new FormData();
    for (const { name, value } of target.parameters) form.append(name, value);
    form.append('file', new Blob([image.bytes], { type: image.mime }), filename);

    const put = await fetch(target.url, { method: 'POST', body: form });
    if (!put.ok) {
      console.log('staged upload failed', put.status, await put.text());
      return null;
    }

    const made = await admin(
      env,
      `mutation($files: [FileCreateInput!]!) {
        fileCreate(files: $files) {
          files { id fileStatus }
          userErrors { field message code }
        }
      }`,
      { files: [{ originalSource: target.resourceUrl, contentType: 'IMAGE', alt }] }
    );

    const file = made.fileCreate?.files?.[0];
    const fileErrors = made.fileCreate?.userErrors || [];
    if (fileErrors.length || !file?.id) {
      console.log('fileCreate rejected', JSON.stringify(fileErrors));
      return null;
    }
    return file.id;
  } catch (err) {
    console.log('image upload threw', err && err.message);
    return null;
  }
}

/* --------------------------------------------------------------- rate limits */

/**
 * Only enforced when a KV namespace is bound, since a Worker keeps nothing
 * between requests on its own. Without it the honeypot and the clock are the
 * only brakes, which is survivable while the endpoint is unpublished and not a
 * moment longer.
 */
async function rateLimited(request, env) {
  if (!env.REVIEW_RATE) return false;

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const key = `ip:${ip}`;
  const count = Number((await env.REVIEW_RATE.get(key)) || 0);
  if (count >= Number(env.RATE_PER_DAY || 5)) return true;

  await env.REVIEW_RATE.put(key, String(count + 1), { expirationTtl: 86400 });
  return false;
}

/* -------------------------------------------------------------------- admin */

/**
 * Cached across requests that happen to land on the same isolate. Shopify's
 * client-credentials tokens last 24h, so this is nearly always a hit; when the
 * isolate is recycled the cost is one extra round trip, which is cheaper than
 * carrying a KV read on every submission.
 */
let tokenCache = { value: null, expiresAt: 0 };

/**
 * Since 1 January 2026 a Dev Dashboard app has no token to copy out of the UI —
 * there is a client id and secret, and the app exchanges them itself. The
 * exchange only works for a store in the app's own organization, which is
 * exactly this case.
 *
 * ADMIN_TOKEN still wins if it is set, for a legacy admin-created custom app
 * whose `shpat_…` token does not expire.
 */
async function accessToken(env) {
  if (env.ADMIN_TOKEN) return env.ADMIN_TOKEN;

  if (tokenCache.value && Date.now() < tokenCache.expiresAt) return tokenCache.value;

  const res = await fetch(`https://${env.SHOP}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: env.CLIENT_ID,
      client_secret: env.CLIENT_SECRET,
    }),
  });

  if (!res.ok) {
    console.log('token exchange failed', res.status, await res.text());
    throw new Error('token exchange failed');
  }

  const json = await res.json();
  /* Renewed five minutes early: a token that expires mid-flight would surface
     as a mystery 401 on an otherwise valid submission. */
  tokenCache = {
    value: json.access_token,
    expiresAt: Date.now() + (Number(json.expires_in || 86399) - 300) * 1000,
  };
  return tokenCache.value;
}

async function admin(env, query, variables, allowRetry = true) {
  const res = await fetch(`https://${env.SHOP}/admin/api/${env.API_VERSION}/graphql.json`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Shopify-Access-Token': await accessToken(env),
    },
    body: JSON.stringify({ query, variables }),
  });

  /* A token can be cut short — the app reinstalled, the secret rotated — so one
     401 buys a fresh exchange rather than a failed review. */
  if (res.status === 401 && allowRetry && !env.ADMIN_TOKEN) {
    tokenCache = { value: null, expiresAt: 0 };
    return admin(env, query, variables, false);
  }

  if (!res.ok) {
    console.log('admin api http error', res.status, await res.text());
    throw new Error('admin api error');
  }

  const json = await res.json();
  if (json.errors) {
    console.log('admin api errors', JSON.stringify(json.errors));
    throw new Error('admin api error');
  }
  return json.data;
}

/* ------------------------------------------------------------------- helpers */

function productGid(id) {
  const raw = String(id);
  return raw.startsWith('gid://') ? raw : `gid://shopify/Product/${raw}`;
}

/**
 * Tags out, entities neutralised, whitespace tidied. The theme's row snippet
 * escapes on render as well — this is the copy that gets stored, and storing
 * markup that only renders safely by luck is how the next template to print it
 * inherits a hole.
 */
function clean(value) {
  return String(value == null ? '' : value)
    .replace(/<[^>]*>/g, '')
    .replace(/[<>]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

function truthy(value) {
  return String(value).toLowerCase() === 'true';
}

function originAllowed(request, env) {
  if (!env.ALLOWED_ORIGIN) return true;
  const origin = request.headers.get('Origin');
  /* Same-origin requests behind an app proxy send no Origin at all. */
  if (!origin) return true;
  return env.ALLOWED_ORIGIN.split(',').map((s) => s.trim()).includes(origin);
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGIN || '').split(',').map((s) => s.trim());
  return {
    'Access-Control-Allow-Origin': allowed.includes(origin) ? origin : allowed[0] || '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

function reply(status, payload, cors) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...cors },
  });
}
