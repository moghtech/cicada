# cicada_client

TypeScript client for the [Cicada](https://docs.mogh.tech/cicada) API. It has the request and response types of the API and a typed client.

```sh
npm install cicada_client
```

```ts
import { CicadaClient } from "cicada_client";

const cicada = CicadaClient("https://cicada.example.com", {
  type: "signing-key",
  params: { privateKey: process.env.CICADA_SIGNING_KEY! },
});

const node = await cicada.read("GetNode", {
  id,
  interpolated: true,
  environments: ["app/prod"],
});
await cicada.write("UpdateSecretData", { id: secretId, data: "new-value" });
```

The second argument is the credential: a `jwt`, an `api-key`, a `signing-key`, or a `device` key. A client with a `signing-key` or a `device` key signs each request with WebCrypto. It needs a runtime that has Ed25519 there: Node 22 or later, Deno, Bun, or a current browser.

Refer to the [API docs](https://docs.mogh.tech/cicada/docs/integrations/api) for the authentication methods and the error responses.
