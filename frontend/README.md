# CyberScan Lite Frontend

The frontend is a React 19 single-page web application built with Vite.

## Run locally

From this directory, install dependencies and start the development server:

```sh
npm ci
npm run dev
```

Start the FastAPI backend using the instructions in the repository's root README. Frontend API requests are centralized in `src/utils/api.js`.

## Quality checks

```sh
npm test
npm run lint
npm run build
```
