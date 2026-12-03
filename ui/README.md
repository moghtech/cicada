# Cicada UI

The browser UI for [Cicada](https://docs.mogh.tech/cicada) Core — a React + [Mantine](https://mantine.dev) app built with Vite, talking to Core through the TypeScript client in [`client/ts`](../client/ts).

## Development

```sh
npm install   # install dependencies (links ../client/ts via file:)
npm run dev   # dev server on http://localhost:3220, calling Core at VITE_CICADA_HOST (CORS: docsite/docs/development.md)
npm run build # typecheck + production build to dist/
```

`npm run dev` expects a running Core and a `ui/.env.development` pointing at it (`VITE_CICADA_HOST=http://localhost:9220`) — see the [development docs](https://docs.mogh.tech/cicada/docs/development) for the full local setup, including regenerating the client types after API changes.

In production, Core serves the built `dist/` folder itself (the `ui_directory` config, `/app/ui` in the official image).
