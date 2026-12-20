# Rudraveksh

**Android Malware Intelligence Platform** — Static and dynamic APK malware analysis powered by a React + TypeScript frontend, Express proxy/AI server, Python FastAPI backend, MongoDB, and an Android emulator sandbox instrumented with ADB and Frida.

---

## Features

- **APK Upload & Scanning**: Upload `.apk` files (up to 100 MB) and track multi-stage inspection progress with risk scoring and scan history.
- **Static & Dynamic Analysis**: Inspect `AndroidManifest.xml`, `classes.dex`, permissions, URLs, and runtime behavior inside an isolated Android sandbox (`rudraveksh_sandbox`) using ADB and Frida.
- **Analyst Authentication**: Standard login/register, Google OAuth, and QR-code-based session verification (`/auth` and `/qr`).
- **AI Security Assistant**: Built-in chat endpoint (`/api/chat`) powered by Gemini for explaining risky Android permissions, malware families, and APK findings.
- **Unified Proxy Server**: Express (`server.ts`) serves the frontend, handles rate limiting/CORS, exposes `/api/health` and `/api/chat`, and proxies `/auth`, `/qr`, and `/scans` to FastAPI.

---

## Tech Stack

- **Frontend**: React, TypeScript, Vite, Tailwind CSS
- **Middleware / AI Server**: Node.js, Express (`server.ts`), `@google/genai`
- **Backend**: Python, FastAPI, Uvicorn, MongoDB (`AsyncMongoClient`)
- **Dynamic Sandbox**: Android SDK (`adb`, `avdmanager`), Frida (`frida-server`)

---

## Project Structure

```text
Rudraveksh/
├── Backend/                 # Python FastAPI service & APK analysis modules

│   └── app/
│       └── analysis/        # Static/dynamic analyzers (e.g., url_analyzer.py)
└── forented/
    └── my-project/          # React + TypeScript + Vite frontend & Express server
        ├── server.ts
        └── src/
