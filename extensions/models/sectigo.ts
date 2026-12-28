/**
 * Reads from Sectigo Certificate Manager (SCM).
 *
 * Logs in with an API client ID and secret (OAuth2 client credentials), then
 * calls the SCM REST API with the short-lived token it gets back.
 *
 * @module
 */

import { z } from "npm:zod@4.4.3";

const TOKEN_URL =
  "https://auth.sso.sectigo.com/auth/realms/apiclients/protocol/openid-connect/token";
const API_URL = "https://admin.enterprise.sectigo.com/api";
const PAGE_SIZE = 100;
const TIMEOUT_MS = 30_000;
const MAX_ATTEMPTS = 3;
const MAX_WAIT_SECONDS = 30;
// Our format names -> Sectigo's codes. All are text; none has a private key.
const FORMATS = {
  "full-chain": "x509", // PEM: root, intermediates, certificate
  "certificate": "x509CO", // PEM: your certificate only
  "bundle": "x509IOR", // PEM: intermediates and root only
  "pkcs7": "base64", // PKCS#7 (.p7b): the chain in one block
} as const;

const GlobalArgs = z.object({
  clientId: z.string().meta({ sensitive: true }),
  clientSecret: z.string().meta({ sensitive: true }),
});

interface MethodContext {
  globalArgs: z.infer<typeof GlobalArgs>;
  logger: { info: (msg: string, props?: Record<string, unknown>) => void };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

/**
 * fetch with a timeout that never follows redirects (so credentials are not sent
 * elsewhere). When Sectigo answers 429 "too many requests", wait and try again.
 */
async function fetchWithRetry(
  url: string,
  init: RequestInit,
): Promise<Response> {
  for (let attempt = 1;; attempt++) {
    const response = await fetch(url, {
      ...init,
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (response.status !== 429 || attempt === MAX_ATTEMPTS) return response;
    await response.body?.cancel();
    const seconds = Number(response.headers.get("Retry-After") ?? attempt * 2);
    const wait = Number.isFinite(seconds)
      ? Math.min(seconds, MAX_WAIT_SECONDS)
      : attempt * 2;
    await new Promise((resolve) => setTimeout(resolve, wait * 1000));
  }
}

/** Read a JSON list from a reply, failing clearly if Sectigo sent something else. */
async function readList(
  response: Response,
): Promise<Record<string, unknown>[]> {
  const body = await response.json();
  if (!Array.isArray(body)) throw new Error("Sectigo did not return a list");
  return body;
}

/** Trade the client ID and secret for an access token. */
async function getToken(context: MethodContext): Promise<string> {
  const response = await fetchWithRetry(TOKEN_URL, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: context.globalArgs.clientId,
      client_secret: context.globalArgs.clientSecret,
    }),
  });
  if (!response.ok) {
    throw new Error(
      `Sectigo login failed: HTTP ${response.status} ${await response.text()}`,
    );
  }
  const { access_token } = await response.json();
  if (!access_token) throw new Error("Sectigo login returned no access token");
  return access_token;
}

/**
 * Save a downloaded certificate and return where it went. Without `outDir` it
 * goes to ~/Downloads. A given `outDir` is created if it does not exist.
 */
async function saveCertificate(
  sslId: number,
  format: string,
  content: string,
  outDir?: string,
) {
  const home = Deno.env.get("HOME");
  const dir = outDir ?? (home ? `${home}/Downloads` : undefined);
  if (!dir) {
    throw new Error("HOME is not set. Pass outDir to choose where to save.");
  }
  await Deno.mkdir(dir, { recursive: true });
  const extension = format === "pkcs7" ? "p7b" : "pem";
  const path = `${
    dir.replace(/\/+$/, "")
  }/sectigo-${sslId}-${format}.${extension}`;
  await Deno.writeTextFile(path, content);
  return path;
}

/** GET one SCM API path with a fresh token; throws on any error status. */
async function sectigoGet(context: MethodContext, path: string) {
  const token = await getToken(context);
  const response = await fetchWithRetry(`${API_URL}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(
      `Sectigo returned HTTP ${response.status} for ${path}: ${await response
        .text()}`,
    );
  }
  return response;
}

/**
 * The `@dappen/sectigo` behavior: list certificate types, find certificates and
 * domains, and download certificates. Every method only reads from Sectigo.
 */
export const model = {
  type: "@dappen/sectigo",
  version: "2026.12.28.1",
  upgrades: [{
    toVersion: "2026.12.24.2",
    description: "Add certificate search and download",
    upgradeAttributes: (old: Record<string, unknown>) => old,
  }, {
    toVersion: "2026.12.24.3",
    description: "Add domain search",
    upgradeAttributes: (old: Record<string, unknown>) => old,
  }, {
    toVersion: "2026.12.28.1",
    description: "download_cert accepts outDir",
    upgradeAttributes: (old: Record<string, unknown>) => old,
  }],
  globalArguments: GlobalArgs,
  resources: {
    "cert_types": {
      description: "SSL certificate types this API client can see",
      schema: z.object({
        types: z.array(z.record(z.string(), z.unknown())),
        fetchedAt: z.string(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    "cert_search": {
      description: "Certificates matching a name",
      schema: z.object({
        commonName: z.string(),
        certs: z.array(z.record(z.string(), z.unknown())),
        mayHaveMore: z.boolean(),
        fetchedAt: z.string(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    "domain_search": {
      description: "Domains matching a name, with their validation status",
      schema: z.object({
        domain: z.string(),
        domains: z.array(z.record(z.string(), z.unknown())),
        validations: z.array(z.record(z.string(), z.unknown())),
        mayHaveMore: z.boolean(),
        fetchedAt: z.string(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    "cert_file": {
      description: "A downloaded certificate as text (public, no private key)",
      schema: z.object({
        sslId: z.number(),
        format: z.string(),
        filePath: z.string(),
        content: z.string(),
        fetchedAt: z.string(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
  },
  methods: {
    list_cert_types: {
      description: "List the SSL certificate types (read-only)",
      arguments: z.object({}),
      execute: async (_args: Record<string, never>, context: MethodContext) => {
        context.logger.info("Listing certificate types");
        const types = await readList(
          await sectigoGet(context, "/ssl/v1/types"),
        );
        context.logger.info("Found {count} certificate types", {
          count: types.length,
        });
        const handle = await context.writeResource("cert_types", "cert_types", {
          types,
          fetchedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
    find_certs: {
      description:
        "Find certificates by common name: status, expiry and owner (read-only)",
      arguments: z.object({
        commonName: z.string().min(1).describe("Hostname on the certificate"),
      }),
      execute: async (args: { commonName: string }, context: MethodContext) => {
        context.logger.info("Searching for {commonName}", {
          commonName: args.commonName,
        });
        const query = new URLSearchParams({
          commonName: args.commonName,
          size: String(PAGE_SIZE),
        });
        const certs = await readList(
          await sectigoGet(context, `/ssl/v1?${query}`),
        );
        context.logger.info("Found {count} certificates", {
          count: certs.length,
        });
        const handle = await context.writeResource(
          "cert_search",
          // One saved search per name; "*" and "/" are not safe in names.
          `cert_search_${args.commonName.replace(/[^A-Za-z0-9.-]/g, "_")}`,
          {
            commonName: args.commonName,
            certs,
            mayHaveMore: certs.length === PAGE_SIZE,
            fetchedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },
    find_domains: {
      description:
        "Find domains by name: registration and validation status (read-only)",
      arguments: z.object({
        domain: z.string().min(1).describe("Domain name, like example.com"),
      }),
      execute: async (args: { domain: string }, context: MethodContext) => {
        context.logger.info("Searching for domain {domain}", {
          domain: args.domain,
        });
        const size = String(PAGE_SIZE);
        const domains = await readList(
          await sectigoGet(
            context,
            `/domain/v1?${new URLSearchParams({ name: args.domain, size })}`,
          ),
        );
        const validations = await readList(
          await sectigoGet(
            context,
            `/dcv/v1/validation?${new URLSearchParams({
              domain: args.domain,
              size,
            })}`,
          ),
        );
        context.logger.info("Found {count} domains", { count: domains.length });
        const handle = await context.writeResource(
          "domain_search",
          `domain_search_${args.domain.replace(/[^A-Za-z0-9.-]/g, "_")}`,
          {
            domain: args.domain,
            domains,
            validations,
            mayHaveMore: domains.length === PAGE_SIZE ||
              validations.length === PAGE_SIZE,
            fetchedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },
    download_cert: {
      description:
        "Download an issued certificate, its bundle or full chain to ~/Downloads, or to outDir (read-only)",
      arguments: z.object({
        sslId: z.number().int().positive().describe("ID from find_certs"),
        format: z.enum(["full-chain", "certificate", "bundle", "pkcs7"])
          .default("full-chain"),
        outDir: z.string().min(1).optional().describe(
          "Folder to save into (created if missing). Default: ~/Downloads",
        ),
      }),
      execute: async (
        args: { sslId: number; format: keyof typeof FORMATS; outDir?: string },
        context: MethodContext,
      ) => {
        context.logger.info("Downloading certificate {sslId}", {
          sslId: args.sslId,
        });
        const response = await sectigoGet(
          context,
          `/ssl/v1/collect/${args.sslId}?format=${FORMATS[args.format]}`,
        );
        const content = await response.text();
        if (!content.startsWith("-----BEGIN")) {
          throw new Error("Sectigo did not return a certificate");
        }
        const filePath = await saveCertificate(
          args.sslId,
          args.format,
          content,
          args.outDir,
        );
        context.logger.info("Saved {filePath}", { filePath });
        const handle = await context.writeResource(
          "cert_file",
          `cert_file_${args.sslId}_${args.format}`,
          {
            sslId: args.sslId,
            format: args.format,
            filePath,
            content,
            fetchedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },
  },
};
