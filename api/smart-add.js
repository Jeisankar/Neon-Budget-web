const ALLOWED_BINARY_MIME_PREFIXES = ['image/', 'audio/'];
const ALLOWED_EXACT_MIMES = new Set(['application/pdf']);
const MAX_ATTACHMENTS = 10;
const MAX_NOTE_CHARS = 10000;
const MAX_TEXT_PART_CHARS = 200000;
const DEFAULT_GEMINI_MODEL = 'gemini-3.1-flash-lite-preview';

function setCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Auth-Type');
  res.setHeader('Cache-Control', 'no-store');
}

function isAllowedMimeType(mimeType) {
  if (typeof mimeType !== 'string') return false;
  const normalized = mimeType.trim().toLowerCase();
  if (ALLOWED_EXACT_MIMES.has(normalized)) return true;
  return ALLOWED_BINARY_MIME_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

function parseAllowedClientIds() {
  const raw = process.env.GOOGLE_ALLOWED_CLIENT_IDS || '';
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function matchesProjectClient(candidate, allowedProjects) {
  if (!candidate || !candidate.endsWith('.apps.googleusercontent.com')) return false;
  const dashIdx = candidate.indexOf('-');
  if (dashIdx <= 0) return false;
  return allowedProjects.has(candidate.slice(0, dashIdx));
}

async function verifyGoogleToken(token, explicitType) {
  const cleanToken = (token || '').trim();
  if (!cleanToken) {
    return { ok: false, status: 401, error: 'Missing Google authentication token.' };
  }

  const looksLikeJwt = cleanToken.split('.').length === 3;
  const useIdToken = explicitType === 'id_token' || (explicitType !== 'access_token' && looksLikeJwt);

  const endpoint = useIdToken
    ? `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(cleanToken)}`
    : `https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=${encodeURIComponent(cleanToken)}`;

  const googleRes = await fetch(endpoint);
  if (!googleRes.ok) {
    return { ok: false, status: 401, error: 'Invalid or expired Google session token.' };
  }

  const info = await googleRes.json();
  let email = (info.email || '').trim().toLowerCase();
  let emailVerified = info.email_verified === true || info.email_verified === 'true';

  if (!useIdToken && (!email || !emailVerified)) {
    const userInfoRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${cleanToken}` },
    });
    if (userInfoRes.ok) {
      const profile = await userInfoRes.json();
      email = (profile.email || email || '').trim().toLowerCase();
      if (profile.email_verified === true || profile.email_verified === 'true') {
        emailVerified = true;
      }
    }
  }

  if (!email || !emailVerified) {
    return { ok: false, status: 401, error: 'Verified Google account email is required.' };
  }

  const allowedClients = parseAllowedClientIds();
  if (allowedClients.length > 0) {
    const allowedProjects = new Set(
      allowedClients
        .map((id) => {
          const dashIdx = id.indexOf('-');
          return dashIdx > 0 ? id.slice(0, dashIdx) : '';
        })
        .filter((p) => /^\d+$/.test(p))
    );
    const tokenAudience = (info.aud || '').trim();
    const authorizedParty = (info.azp || '').trim();
    const matchesAllowedClient =
      allowedClients.includes(tokenAudience) ||
      allowedClients.includes(authorizedParty) ||
      matchesProjectClient(tokenAudience, allowedProjects) ||
      matchesProjectClient(authorizedParty, allowedProjects);
    if (!matchesAllowedClient) {
      return { ok: false, status: 403, error: 'Token was not issued for Neon Budget.' };
    }
  }

  return { ok: true, email };
}

async function verifyRevenueCatPro(email) {
  const secretKey = (process.env.REVENUECAT_SECRET_KEY || '').trim();
  if (!secretKey) {
    // Optional: configure REVENUECAT_SECRET_KEY in Vercel to enforce server-side Pro checks.
    return { ok: true };
  }

  const rcRes = await fetch(
    `https://api.revenuecat.com/v1/subscribers/${encodeURIComponent(email)}`,
    {
      headers: {
        Authorization: `Bearer ${secretKey}`,
        Accept: 'application/json',
      },
    }
  );

  if (rcRes.status === 404) {
    return { ok: false, status: 403, error: 'Neon Budget Pro subscription required.' };
  }
  if (!rcRes.ok) {
    return { ok: false, status: 502, error: 'Unable to verify Pro subscription right now.' };
  }

  const data = await rcRes.json();
  const entitlement = data?.subscriber?.entitlements?.premium;
  if (!entitlement) {
    return { ok: false, status: 403, error: 'Neon Budget Pro subscription required.' };
  }

  if (entitlement.expires_date) {
    const expiresAt = Date.parse(entitlement.expires_date);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      return { ok: false, status: 403, error: 'Your Neon Budget Pro subscription has expired.' };
    }
  }

  return { ok: true };
}

function buildServerPrompt({ today, categories, userNote, hasAttachments, hasAudio }) {
  const safeToday = /^\d{4}-\d{2}-\d{2}$/.test(today || '')
    ? today
    : new Date().toISOString().slice(0, 10);

  const safeCategories = Array.isArray(categories)
    ? categories
        .map((c) => String(c || '').trim())
        .filter(Boolean)
        .slice(0, 120)
        .join(', ')
    : '';

  if (hasAudio && !hasAttachments && !userNote) {
    return [
      `Date: ${safeToday}`,
      `Categories: [${safeCategories}]`,
      'Listen to audio. Return a JSON array of transactions exactly: [{"Amount":0,"Date":"YYYY-MM-DD","Category":"","Description":"","Type":"Expense"}]',
      'If only one transaction is found, still return it inside a JSON array.',
    ].join('\n');
  }

  if (!hasAttachments && !hasAudio) {
    return [
      `Date: ${safeToday}`,
      `Categories: [${safeCategories}]`,
      `Input: ${JSON.stringify(userNote)}`,
      'Return a JSON array of transactions exactly: [{"Amount":0,"Date":"YYYY-MM-DD","Category":"","Description":"","Type":"Expense"}]',
      'If only one transaction is found, still return it inside a JSON array.',
    ].join('\n');
  }

  const noteSection = userNote
    ? `User Note / Instructions: ${JSON.stringify(userNote)}\n`
    : '';

  return [
    `Today's Date: ${safeToday}`,
    `Available Categories: [${safeCategories}]`,
    noteSection,
    'Analyze the attached file(s) (receipts, invoices, payment screenshots, audio notes, PDF statements, spreadsheets, CSV, or data files) and extract ALL financial transactions.',
    'Rules:',
    '- If an image or PDF is a single receipt/bill with item lines and a total paid, return it as ONE transaction for the final total unless the User Note asks to split or itemize it.',
    '- If a file is a bank/card statement, ledger, CSV, or spreadsheet with multiple entries, extract EVERY transaction row.',
    '- Return a JSON array with objects matching this exact schema: [{"Amount":0,"Date":"YYYY-MM-DD","Category":"","Description":"","Type":"Expense"}]',
    '- "Amount" must be a positive number without currency symbols or commas.',
    `- "Date" must be YYYY-MM-DD (use ${safeToday} only if no date is found in the document).`,
    '- "Type" must be "Expense" (debits, purchases, payments) or "Income" (credits, deposits, salary, refunds).',
    '- "Category" should match the closest category from Available Categories, or a short sensible category if none fits.',
    '- "Description" should concisely identify the merchant/payee and purpose.',
    '- If no financial transactions exist in the attachment, return [].',
  ]
    .filter(Boolean)
    .join('\n');
}

function extractJsonArray(rawText) {
  const cleaned = String(rawText || '')
    .replace(/```json/gi, '')
    .replace(/```/g, '')
    .trim();

  let candidate = cleaned;
  const arrMatch = cleaned.match(/\[[\s\S]*\]/);
  if (arrMatch) {
    candidate = arrMatch[0];
  } else {
    const objMatch = cleaned.match(/\{[\s\S]*\}/);
    if (objMatch) {
      candidate = `[${objMatch[0]}]`;
    }
  }

  const decoded = JSON.parse(candidate);
  if (Array.isArray(decoded)) {
    return decoded.filter((item) => item && typeof item === 'object' && !Array.isArray(item));
  }
  if (decoded && typeof decoded === 'object') {
    return [decoded];
  }
  return [];
}

module.exports = async function handler(req, res) {
  setCorsHeaders(res);

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const geminiApiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!geminiApiKey) {
    return res.status(500).json({ error: 'Server GEMINI_API_KEY is not configured.' });
  }

  try {
    const authHeader = String(req.headers.authorization || '');
    const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
    const token = bearerMatch ? bearerMatch[1].trim() : '';
    const authType = String(req.headers['x-auth-type'] || '').trim().toLowerCase();

    const authResult = await verifyGoogleToken(token, authType);
    if (!authResult.ok) {
      return res.status(authResult.status).json({ error: authResult.error });
    }

    const proResult = await verifyRevenueCatPro(authResult.email);
    if (!proResult.ok) {
      return res.status(proResult.status).json({ error: proResult.error });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const userNote = String(body.userNote || '').trim();
    const rawAttachments = Array.isArray(body.attachments) ? body.attachments : [];

    if (!userNote && rawAttachments.length === 0) {
      return res.status(400).json({ error: 'Please provide text input or at least one attachment.' });
    }
    if (userNote.length > MAX_NOTE_CHARS) {
      return res.status(400).json({ error: 'Input note exceeds maximum length.' });
    }
    if (rawAttachments.length > MAX_ATTACHMENTS) {
      return res.status(400).json({ error: 'Too many attachments in one request.' });
    }

    const attachmentParts = [];
    let hasAudio = false;
    let hasNonAudioAttachments = false;

    for (const item of rawAttachments) {
      if (!item || typeof item !== 'object') {
        return res.status(400).json({ error: 'Invalid attachment payload.' });
      }
      if (typeof item.text === 'string') {
        const textVal = item.text.trim();
        if (!textVal) {
          return res.status(400).json({ error: 'Attachment text cannot be empty.' });
        }
        attachmentParts.push({
          text: textVal.length > MAX_TEXT_PART_CHARS
            ? `${textVal.slice(0, MAX_TEXT_PART_CHARS)}\n...[truncated]`
            : textVal,
        });
        hasNonAudioAttachments = true;
      } else if (item.inlineData && typeof item.inlineData === 'object') {
        const mimeType = String(item.inlineData.mimeType || '').trim().toLowerCase();
        const base64Data = String(item.inlineData.data || '').trim();
        if (!isAllowedMimeType(mimeType) || !base64Data) {
          return res.status(400).json({ error: 'Unsupported or empty inline attachment data.' });
        }
        if (mimeType.startsWith('audio/')) {
          hasAudio = true;
        } else {
          hasNonAudioAttachments = true;
        }
        attachmentParts.push({
          inlineData: {
            mimeType,
            data: base64Data,
          },
        });
      } else {
        return res.status(400).json({ error: 'Attachment must contain text or inlineData.' });
      }
    }

    const prompt = buildServerPrompt({
      today: body.today,
      categories: body.categories,
      userNote,
      hasAttachments: hasNonAudioAttachments || rawAttachments.length > 1,
      hasAudio,
    });

    const model = (process.env.GEMINI_MODEL || DEFAULT_GEMINI_MODEL).trim();
    const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;

    const geminiRes = await fetch(geminiUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': geminiApiKey,
      },
      body: JSON.stringify({
        contents: [
          {
            role: 'user',
            parts: [{ text: prompt }, ...attachmentParts],
          },
        ],
        generationConfig: {
          temperature: 0.0,
          responseMimeType: 'application/json',
        },
      }),
    });

    const geminiPayload = await geminiRes.json();
    if (!geminiRes.ok) {
      const apiMsg = geminiPayload?.error?.message || `Gemini upstream failed (${geminiRes.status})`;
      return res.status(502).json({ error: apiMsg });
    }

    const rawText = (geminiPayload?.candidates?.[0]?.content?.parts || [])
      .map((p) => p?.text || '')
      .join('');

    const transactions = extractJsonArray(rawText || '[]');
    return res.status(200).json({ transactions });
  } catch (err) {
    console.error('Smart Add Proxy Error:', err);
    return res.status(500).json({ error: 'Failed to process Smart Add request.' });
  }
};
