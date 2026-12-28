import { assertEquals, assertRejects } from "jsr:@std/assert@1.0.19";
import { model } from "./sectigo.ts";

/** Run `body` with fetch replaced: first the login reply, then the API reply. */
async function withFakeSectigo(
  replies: Response[],
  body: (urls: string[]) => Promise<void>,
) {
  const realFetch = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = (input) => {
    urls.push(String(input));
    return Promise.resolve(replies[urls.length - 1]);
  };
  try {
    await body(urls);
  } finally {
    globalThis.fetch = realFetch;
  }
}

function fakeContext(written: Record<string, unknown>[]) {
  return {
    globalArgs: { clientId: "id", clientSecret: "secret" },
    logger: { info: () => {} },
    writeResource: (_spec: string, name: string, data: unknown) => {
      written.push({ name, data });
      return Promise.resolve({ name });
    },
  };
}

const login = () => Response.json({ access_token: "token" });

Deno.test("find_certs saves the matches under the searched name", async () => {
  const written: Record<string, unknown>[] = [];
  await withFakeSectigo(
    [login(), Response.json([{ sslId: 1 }])],
    async (urls) => {
      await model.methods.find_certs.execute(
        { commonName: "*.example.com" },
        fakeContext(written),
      );
      assertEquals(urls[1].includes("commonName=*.example.com"), true);
    },
  );
  assertEquals(written[0].name, "cert_search__.example.com");
});

Deno.test("a failed login throws and saves nothing", async () => {
  const written: Record<string, unknown>[] = [];
  await withFakeSectigo([new Response("nope", { status: 401 })], async () => {
    await assertRejects(
      () => model.methods.list_cert_types.execute({}, fakeContext(written)),
      Error,
      "Sectigo login failed: HTTP 401",
    );
  });
  assertEquals(written.length, 0);
});

Deno.test("an API error throws and saves nothing", async () => {
  const written: Record<string, unknown>[] = [];
  await withFakeSectigo(
    [login(), new Response("no", { status: 403 })],
    async () => {
      await assertRejects(
        () => model.methods.list_cert_types.execute({}, fakeContext(written)),
        Error,
        "Sectigo returned HTTP 403",
      );
    },
  );
  assertEquals(written.length, 0);
});

Deno.test("download_cert saves the certificate to Downloads", async () => {
  const realHome = Deno.env.get("HOME")!;
  const home = await Deno.makeTempDir();
  await Deno.mkdir(`${home}/Downloads`);
  Deno.env.set("HOME", home);
  const pem = "-----BEGIN CERTIFICATE-----\nfake\n";
  const written: Record<string, unknown>[] = [];
  try {
    await withFakeSectigo([login(), new Response(pem)], async (urls) => {
      await model.methods.download_cert.execute(
        { sslId: 7, format: "certificate" },
        fakeContext(written),
      );
      assertEquals(urls[1].endsWith("/ssl/v1/collect/7?format=x509CO"), true);
    });
    const path = `${home}/Downloads/sectigo-7-certificate.pem`;
    assertEquals(await Deno.readTextFile(path), pem);
  } finally {
    Deno.env.set("HOME", realHome);
    await Deno.remove(home, { recursive: true });
  }
});

Deno.test("download_cert saves into outDir and creates it", async () => {
  const base = await Deno.makeTempDir();
  const outDir = `${base}/certs/new`;
  const pem = "-----BEGIN CERTIFICATE-----\nfake\n";
  try {
    await withFakeSectigo([login(), new Response(pem)], async () => {
      await model.methods.download_cert.execute(
        { sslId: 9, format: "full-chain", outDir },
        fakeContext([]),
      );
    });
    assertEquals(
      await Deno.readTextFile(`${outDir}/sectigo-9-full-chain.pem`),
      pem,
    );
  } finally {
    await Deno.remove(base, { recursive: true });
  }
});

Deno.test("download_cert without HOME or outDir says what to do", async () => {
  const realHome = Deno.env.get("HOME")!;
  Deno.env.delete("HOME");
  try {
    await withFakeSectigo(
      [login(), new Response("-----BEGIN CERTIFICATE-----\nx\n")],
      async () => {
        await assertRejects(
          () =>
            model.methods.download_cert.execute(
              { sslId: 1, format: "certificate" },
              fakeContext([]),
            ),
          Error,
          "Pass outDir",
        );
      },
    );
  } finally {
    Deno.env.set("HOME", realHome);
  }
});

Deno.test("a 429 reply is tried again", async () => {
  const busy = new Response("", {
    status: 429,
    headers: { "Retry-After": "0" },
  });
  await withFakeSectigo([busy, login(), Response.json([])], async (urls) => {
    await model.methods.list_cert_types.execute({}, fakeContext([]));
    assertEquals(urls.length, 3);
  });
});

Deno.test("find_domains saves domains with their validation status", async () => {
  const written: Record<string, unknown>[] = [];
  const replies = [
    login(),
    Response.json([{ id: 1 }]),
    login(),
    Response.json([{ dcvStatus: "VALIDATED" }]),
  ];
  await withFakeSectigo(replies, async (urls) => {
    await model.methods.find_domains.execute(
      { domain: "example.com" },
      fakeContext(written),
    );
    assertEquals(urls[1].includes("/domain/v1?name=example.com"), true);
    assertEquals(
      urls[3].includes("/dcv/v1/validation?domain=example.com"),
      true,
    );
  });
  assertEquals(written[0].name, "domain_search_example.com");
});
