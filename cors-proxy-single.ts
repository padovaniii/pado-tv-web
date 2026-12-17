// cors-proxy — arquivo único Deno (gerado para deploy manual no Supabase)
// _shared/upstream.ts e _shared/mask.ts embutidos abaixo; sem imports locais.

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

// ===== _shared/upstream.ts (inline) =====
/**
 * Guard de destino das edge functions (A3).
 *
 * A cors-proxy roda na nuvem: sem isto, qualquer um a usava p/
 * buscar loopback/metadados/rede do provedor da função (SSRF) e
 * como proxy aberto genérico. Aqui: só http/https e host literal
 * público. Hostname que resolve p/ IP privado: o runtime Deno da
 * edge não expõe resolução DNS prévia confiável p/ validar antes
 * do fetch (Deno.resolveDns pode não existir no deploy), então
 * tentamos quando disponível e, se não der, o risco residual é
 * DNS rebinding contra a infra da nuvem — mitigado pelo auth de
 * apikey e pelos tetos/timeout da função. Documentado, não
 * fingido como resolvido.
 */

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value >>> 0;
}

const BLOCKED_IPV4: Array<[string, number]> = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16], // link-local + metadados
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

function isBlockedIp(ip: string): boolean {
  const v4 = ipv4ToInt(ip);
  if (v4 !== null) {
    return BLOCKED_IPV4.some(([base, prefix]) => {
      const baseInt = ipv4ToInt(base) ?? 0;
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      return (v4 & mask) === (baseInt & mask);
    });
  }
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = lower.match(/^(?:::ffff:|::)(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isBlockedIp(mapped[1]);
  const mappedHex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return isBlockedIp(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
  }
  if (!lower.includes(":")) return true; // nem v4 nem v6: bloqueia
  if (lower === "::" || lower === "::1") return true;
  const first = parseInt(lower.split(":")[0] || "0", 16);
  if (Number.isNaN(first)) return true;
  if ((first & 0xfe00) === 0xfc00) return true; // ULA
  if ((first & 0xffc0) === 0xfe80) return true; // link-local
  if ((first & 0xff00) === 0xff00) return true; // multicast
  if (lower.startsWith("2001:db8:") || lower.startsWith("64:ff9b:")) return true;
  return false;
}

function isIpLiteral(host: string): boolean {
  return ipv4ToInt(host) !== null || host.includes(":");
}

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home", ".corp"];

/** Validação síncrona; retorna mensagem de erro ou null se ok. */
function upstreamUrlError(input: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(input);
  } catch {
    return "URL de destino inválida";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "Esquema não permitido";
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host) return "Host ausente";
  if (isIpLiteral(host)) {
    return isBlockedIp(host) ? "Destino privado bloqueado" : null;
  }
  if (host === "localhost" || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    return "Destino local bloqueado";
  }
  if (!host.includes(".")) return "Destino local bloqueado";
  return null;
}

/**
 * Validação completa: síncrona + DNS quando o runtime expõe
 * Deno.resolveDns. Falha de resolução não bloqueia aqui (o
 * fetch decide), mas endereço privado resolvido bloqueia.
 */
async function assertPublicUpstream(input: string): Promise<string | null> {
  const syncError = upstreamUrlError(input);
  if (syncError) return syncError;
  const host = new URL(input).hostname.replace(/^\[|\]$/g, "");
  if (isIpLiteral(host)) return null;
  const resolveDns = (globalThis as any).Deno?.resolveDns;
  if (typeof resolveDns !== "function") return null;
  try {
    const [a, aaaa] = await Promise.all([
      resolveDns(host, "A").catch(() => [] as string[]),
      resolveDns(host, "AAAA").catch(() => [] as string[]),
    ]);
    const all = [...(a ?? []), ...(aaaa ?? [])];
    if (all.some((ip: string) => isBlockedIp(String(ip)))) {
      return "Destino resolve para endereço privado";
    }
  } catch {
    /* sem resolução prévia: segue p/ o fetch */
  }
  return null;
}

// ===== _shared/mask.ts (inline) =====
/**
 * Máscara completa p/ edge functions (B4/A6).
 *
 * Nada de credencial pode ir p/ gateway de IA, log ou resposta
 * de erro: usuário/senha Xtream no caminho (/live/<u>/<p>/...),
 * query sensível (username/password/token/auth/apikey/...),
 * userinfo (user:pass@host), /auth/<token>, URL aninhada
 * codificada em ?url= e pares soltos em texto livre (campo
 * `error` colado pelo usuário pode conter a URL inteira).
 */

const SENSITIVE_PAIR =
  /\b(username|user|password|passwd|pass|pwd|token|access_token|refresh_token|auth|api[_-]?key|apikey|secret|session|signature|sig|t)=([^\s&"'<>\)\]]+)/gi;

const URL_IN_TEXT = /[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;

function maskPathname(pathname: string): string {
  const segments = pathname.split("/");
  const filled = segments
    .map((seg, i) => (seg ? i : -1))
    .filter((i) => i >= 0);
  const maskAt = (pos: number) => {
    const idx = filled[pos];
    if (idx != null) segments[idx] = "***";
  };
  const segAt = (pos: number) => {
    const idx = filled[pos];
    return idx == null ? "" : segments[idx];
  };

  for (let pos = 0; pos < filled.length - 1; pos++) {
    if (/^(auth|token|password|pass|secret|session|key)$/i.test(segAt(pos))) {
      maskAt(pos + 1);
    }
  }
  const first = segAt(0).toLowerCase();
  if (["live", "movie", "series", "timeshift"].includes(first) && filled.length >= 3) {
    maskAt(1);
    maskAt(2);
  } else if (filled.length >= 3) {
    const last = segAt(filled.length - 1);
    const secondLast = segAt(filled.length - 2);
    if (/^\d+(\.[A-Za-z0-9]+)?$/.test(last)) {
      maskAt(filled.length - 3);
      maskAt(filled.length - 2);
    } else if (filled.length >= 4 && /^\d+$/.test(secondLast)) {
      maskAt(filled.length - 4);
      maskAt(filled.length - 3);
    }
  }
  return segments.join("/");
}

function maskOneUrl(raw: string, depth: number): string {
  let candidate = raw.trim();
  // URL percent-encoded (valor de ?url= ainda codificado).
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    try {
      const decoded = decodeURIComponent(candidate);
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(decoded)) candidate = decoded;
    } catch {
      /* mantém original */
    }
  }
  try {
    const u = new URL(candidate);
    if (u.username) u.username = "***";
    if (u.password) u.password = "***";
    u.pathname = maskPathname(u.pathname);
    const keys = Array.from(new Set(Array.from(u.searchParams.keys())));
    for (const key of keys) {
      const values = u.searchParams.getAll(key);
      u.searchParams.delete(key);
      for (const value of values) {
        if (/^(username|user|password|passwd|pass|pwd|token|access_token|refresh_token|auth|api[_-]?key|apikey|secret|session|signature|sig|t)$/i.test(key)) {
          u.searchParams.append(key, "***");
        } else if (depth < 3 && /^[a-z][a-z0-9+.-]*:\/\//i.test(value.trim())) {
          u.searchParams.append(key, maskOneUrl(value, depth + 1));
        } else {
          u.searchParams.append(key, value.replace(SENSITIVE_PAIR, "$1=***"));
        }
      }
    }
    if (u.hash) u.hash = u.hash.replace(SENSITIVE_PAIR, "$1=***");
    return u.toString();
  } catch {
    return candidate
      .replace(/\/(live|movie|series|timeshift)\/[^/?#]+\/[^/?#]+/gi, "/$1/***/***")
      .replace(/\/(auth|token|password|pass|secret|session|key)\/[^/?#\s]+/gi, "/$1/***")
      .replace(SENSITIVE_PAIR, "$1=***");
  }
}

/** Mascara uma URL ou texto livre contendo URL/credencial. */
function maskSensitive(input: unknown): string {
  const text = String(input ?? "");
  if (!text) return "";
  const maskedUrls = text.replace(URL_IN_TEXT, (token) => {
    const trailing = token.match(/[)\].,;]+$/)?.[0] ?? "";
    const core = trailing ? token.slice(0, -trailing.length) : token;
    return maskOneUrl(core, 0) + trailing;
  });
  return maskedUrls.replace(SENSITIVE_PAIR, "$1=***");
}

// ===== cors-proxy/index.ts =====
// A3: limites da função (antes: proxy aberto, sem auth/timeout/teto).
const UPSTREAM_TIMEOUT_MS = 20_000;
const MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
const MAX_TEXT_BYTES = 64 * 1024 * 1024; // JSON/M3U/XMLTV via webFetch

function jsonError(message: string, status: number): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

/**
 * Auth por apikey (chave pública anon do projeto): header
 * `apikey`, `Authorization: Bearer <anon>` ou query `?apikey=`
 * (manifest/segmentos HLS buscados pelo player não mandam
 * header). verify_jwt fica false no config.toml justamente por
 * isso — a checagem é aqui, no código. A chave anon é pública
 * por desenho: isto barra scanner/proxy aberto casual, não é
 * segredo; a proteção real é o guard de destino + limites.
 */
function isAuthorized(req: Request, url: URL): boolean {
  const expected = Deno.env.get("SUPABASE_ANON_KEY") || "";
  if (!expected) return false;
  const presented =
    req.headers.get("apikey") ||
    url.searchParams.get("apikey") ||
    (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  return presented === expected;
}

async function readTextWithLimit(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("Resposta do provedor excede o limite");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-target-url, range, user-agent, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
  "Access-Control-Expose-Headers":
    "content-range, content-length, content-type, accept-ranges, x-upstream-status",
};

function inferContentTypeFromUrl(targetUrl: string): string | null {
  try {
    const path = new URL(targetUrl).pathname.toLowerCase();
    if (path.endsWith(".m3u8")) return "application/vnd.apple.mpegurl";
    if (path.endsWith(".ts") || path.endsWith(".mpegts") || path.endsWith(".m2ts")) return "video/mp2t";
    if (path.endsWith(".m4s")) return "video/iso.segment";
    if (path.endsWith(".mp4") || path.endsWith(".m4v")) return "video/mp4";
    if (path.endsWith(".aac")) return "audio/aac";
    if (path.endsWith(".key")) return "application/octet-stream";
  } catch {
    /* noop */
  }
  return null;
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const url = new URL(req.url);
    if (!isAuthorized(req, url)) {
      return jsonError("Unauthorized", 401);
    }
    // POST nunca funcionou (body não era encaminhado) e nenhum
    // cliente usa: 405 explícito em vez de fingir que encaminha.
    if (req.method !== "GET" && req.method !== "HEAD") {
      return jsonError("Method not allowed", 405);
    }
    const targetUrl =
      req.headers.get("x-target-url") || url.searchParams.get("url");

    if (!targetUrl) {
      return new Response(
        JSON.stringify({ error: "Missing x-target-url header or ?url= param" }),
        {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        }
      );
    }

    // Forward relevant headers from the client request
    const forwardHeaders: Record<string, string> = {
      "User-Agent": "okhttp/4.9.0",
      "Accept": "*/*",
      "Connection": "keep-alive",
      "Referer": "https://google.com/",
      "Origin": "https://google.com",
    };

    const rangeHeader = req.headers.get("range");
    if (rangeHeader) {
      forwardHeaders["Range"] = rangeHeader;
    }

    // Guard de destino a cada salto de redirect (SSRF via 302
    // p/ rede interna é o bypass clássico) + timeout.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
    let response: Response | null = null;
    let finalTargetUrl = targetUrl;
    try {
      let current = targetUrl;
      for (let hop = 0; hop <= 5; hop++) {
        const blocked = await assertPublicUpstream(current);
        if (blocked) {
          clearTimeout(timer);
          return jsonError(blocked, 403);
        }
        response = await fetch(current, {
          method: req.method,
          headers: forwardHeaders,
          redirect: "manual",
          signal: controller.signal,
        });
        const location = response.headers.get("location");
        if ([301, 302, 303, 307, 308].includes(response.status) && location) {
          await response.body?.cancel().catch(() => {});
          if (hop === 5) {
            clearTimeout(timer);
            return jsonError("Muitos redirects do provedor", 502);
          }
          current = new URL(location, current).toString();
          continue;
        }
        finalTargetUrl = current;
        break;
      }
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
    if (!response) {
      clearTimeout(timer);
      return jsonError("Upstream indisponível", 502);
    }
    // Timer segue armado p/ leitura de manifest/texto abaixo;
    // p/ stream binário é desarmado antes de devolver o corpo.

    const upstreamCt =
      response.headers.get("Content-Type") || "application/octet-stream";

    // If upstream returns missing/generic content-type, infer from extension
    let effectiveCt = upstreamCt;
    const ctLower = upstreamCt.toLowerCase();
    if (!upstreamCt || ctLower === "application/octet-stream" || ctLower === "binary/octet-stream") {
      const inferred = inferContentTypeFromUrl(targetUrl);
      if (inferred) effectiveCt = inferred;
    }

    // Para manifests HLS (m3u8), reescrever URLs internas (segmentos e
    // sub-playlists) para também passarem por este proxy, senão o browser
    // falha por CORS ao buscar os .ts/.aac/etc.
    const lowerCt = effectiveCt.toLowerCase();
    const looksLikeM3u8 =
      lowerCt.includes("mpegurl") ||
      lowerCt.includes("vnd.apple.mpegurl") ||
      /\.m3u8(\?|$)/i.test(targetUrl);

    if (looksLikeM3u8 && response.ok) {
      const text = await readTextWithLimit(response, MAX_MANIFEST_BYTES);
      clearTimeout(timer);
      const envBase = (Deno.env.get("SUPABASE_URL") || "").replace(/^http:\/\//, "https://").replace(/\/$/, "");
      const publicHost =
        req.headers.get("x-forwarded-host") || req.headers.get("host") || url.host;
      const proxyOrigin = `${envBase || `https://${publicHost}`}/functions/v1/cors-proxy`;
      const base = new URL(finalTargetUrl);
      const apikey = encodeURIComponent(Deno.env.get("SUPABASE_ANON_KEY") || "");

      const rewriteLine = (line: string) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) {
          // Atributos URI="..." dentro de tags (#EXT-X-KEY, #EXT-X-MEDIA)
          return line.replace(/URI="([^"]+)"/g, (_m, uri) => {
            try {
              const abs = new URL(uri, base).toString();
              return `URI="${proxyOrigin}?url=${encodeURIComponent(abs)}&apikey=${apikey}"`;
            } catch {
              return _m;
            }
          });
        }
        try {
          const abs = new URL(trimmed, base).toString();
          return `${proxyOrigin}?url=${encodeURIComponent(abs)}&apikey=${apikey}`;
        } catch {
          return line;
        }
      };

      const rewritten = text.split(/\r?\n/).map(rewriteLine).join("\n");

      return new Response(rewritten, {
        status: response.status,
        headers: {
          ...corsHeaders,
          "Content-Type": "application/vnd.apple.mpegurl",
          "Cache-Control": "no-store",
        },
      });
    }

    // Servidor do parceiro fora do ar (5xx): devolve erro JSON claro em vez da página HTML
    if (response.status >= 500) {
      clearTimeout(timer);
      await response.body?.cancel().catch(() => {});
      let host = "";
      try { host = new URL(targetUrl).host; } catch { /* ignore */ }
      return new Response(
        JSON.stringify({
          error: "upstream_unavailable",
          upstreamStatus: response.status,
          host,
          message: `O servidor do parceiro (${host}) está fora do ar ou instável (HTTP ${response.status}). Tente novamente em alguns minutos.`,
        }),
        { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json", "X-Upstream-Status": String(response.status) } },
      );
    }

    // Build response headers preserving upstream info for video seeking
    const responseHeaders: Record<string, string> = {
      ...corsHeaders,
      "Content-Type": effectiveCt,
    };

    const contentRange = response.headers.get("Content-Range");
    if (contentRange) {
      responseHeaders["Content-Range"] = contentRange;
    }

    const acceptRanges = response.headers.get("Accept-Ranges");
    if (acceptRanges) {
      responseHeaders["Accept-Ranges"] = acceptRanges;
    }

    const contentLength = response.headers.get("Content-Length");
    if (contentLength) {
      responseHeaders["Content-Length"] = contentLength;
    }

    const isTextLike = /(json|text|xml|mpegurl)/i.test(effectiveCt);
    if (isTextLike && response.ok && req.method !== "HEAD") {
      const text = await readTextWithLimit(response, MAX_TEXT_BYTES);
      clearTimeout(timer);
      delete responseHeaders["Content-Length"];
      return new Response(text, { status: response.status, headers: responseHeaders });
    }

    clearTimeout(timer);
    return new Response(response.body, {
      status: response.status,
      headers: responseHeaders,
    });
  } catch (err) {
    return jsonError(maskSensitive(err instanceof Error ? err.message : String(err)), 502);
  }
});
