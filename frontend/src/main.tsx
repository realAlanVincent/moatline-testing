/*
 * React entry point mounting App and loading stylesheets.
 * Loaded by frontend/index.html.
 */

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/theme.css";
import "./styles/layout.css";
import "./styles/ui.css";
import "./styles/animations.css";
import App from "./App";

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App />
    </StrictMode>
  );
}
