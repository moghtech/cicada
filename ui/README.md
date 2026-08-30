# Cicada UI

The browser UI for [Cicada](https://mogh.tech/cicada) Core — a React + [Mantine](https://mantine.dev) app built with Vite, talking to Core through the TypeScript client in [`client/ts`](../client/ts).

## Development

```sh
yarn          # install dependencies
yarn dev      # dev server on http://localhost:5173, proxied to Core
yarn build    # typecheck + production build to dist/
```

`yarn dev` expects a running Core and a `ui/.env.development` pointing at it (`VITE_CICADA_HOST=http://localhost:9120`) — see the [development docs](https://mogh.tech/cicada/docs/ecosystem/development) for the full local setup, including regenerating the client types after API changes.

In production, Core serves the built `dist/` folder itself (the `ui_path` config, `/app/ui` in the official image).
