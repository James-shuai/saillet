import { ref } from "vue";

export type ThemeMode = "light" | "dark";

export const THEME_STORAGE_KEY = "saillet_theme";

function detectInitialTheme(): ThemeMode {
  if (typeof window === "undefined") return "light";
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // ignore storage errors
  }
  return "light";
}

export const theme = ref<ThemeMode>(detectInitialTheme());

function applyTheme(mode: ThemeMode) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.classList.toggle("dark", mode === "dark");
  root.style.colorScheme = mode;
}

/**
 * Initialize document theme state from localStorage on application startup.
 */
export function initTheme(): ThemeMode {
  const mode = detectInitialTheme();
  theme.value = mode;
  applyTheme(mode);
  return mode;
}

/**
 * Apply and persist the active light or dark theme mode.
 */
export function setTheme(mode: ThemeMode) {
  theme.value = mode;
  applyTheme(mode);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // ignore storage errors
  }
}

/**
 * Toggle between light and dark themes.
 */
export function toggleTheme() {
  setTheme(theme.value === "dark" ? "light" : "dark");
}
