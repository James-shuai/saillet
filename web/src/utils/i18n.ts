import { computed, ref } from "vue";

export type Locale = "zh-CN" | "en-US";

const STORAGE_KEY = "saillet_locale";

function detectInitialLocale(): Locale {
  if (typeof window === "undefined") return "zh-CN";
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "zh-CN" || saved === "en-US") return saved;
  } catch {
    // ignore storage errors
  }
  return "zh-CN";
}

export const locale = ref<Locale>(detectInitialLocale());
export const isZh = computed(() => locale.value === "zh-CN");
export const isEn = computed(() => locale.value === "en-US");

function applyDocumentMeta(next: Locale) {
  if (typeof document === "undefined") return;
  document.documentElement.lang = next;
  document.title =
    next === "zh-CN"
      ? "Saillet 轻帆 · 让交付更轻松。"
      : "Saillet · A lighter way to ship.";
}

applyDocumentMeta(locale.value);

export function setLocale(next: Locale) {
  locale.value = next;
  applyDocumentMeta(next);
  try {
    window.localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // ignore storage errors
  }
}

export function toggleLocale() {
  setLocale(locale.value === "zh-CN" ? "en-US" : "zh-CN");
}

/**
 * Reactive bilingual helper: returns Chinese when locale is zh-CN, English when en-US.
 */
export function t(zh: string, en: string): string {
  return locale.value === "zh-CN" ? zh : en;
}

export function useI18n() {
  return {
    locale,
    isZh,
    isEn,
    setLocale,
    toggleLocale,
    t,
  };
}
