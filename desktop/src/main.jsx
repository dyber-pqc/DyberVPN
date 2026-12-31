// DyberVPN Desktop Client
// Copyright 2026 Dyber, Inc.

import React from "react";
import ReactDOM from "react-dom/client";
import { RouterProvider } from "./router/RouterContext";
import { ErrorBoundary } from "./components/ErrorBoundary";
import App from "./App";
// Fonts are bundled with the app (no requests to Google Fonts at runtime).
import "@fontsource/outfit/300.css";
import "@fontsource/outfit/400.css";
import "@fontsource/outfit/500.css";
import "@fontsource/outfit/600.css";
import "@fontsource/outfit/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "./global.css";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <ErrorBoundary>
      <RouterProvider defaultPage="tunnels">
        <App />
      </RouterProvider>
    </ErrorBoundary>
  </React.StrictMode>
);
