/*
 * React entry point applying saved theme preference, mounting App, and loading stylesheets.
 * Loaded by frontend/index.html.
 */

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/theme.css";
import "./styles/layout.css";
import "./styles/ui.css";
import "./styles/animations.css";
import App from "./App.jsx";

try {
  const saved = window.localStorage.getItem("moatline_theme");
  document.documentElement.dataset.theme = saved === "light" ? "light" : "dark";
} catch {
  document.documentElement.dataset.theme = "dark";
}

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <App />
  </StrictMode>
);
