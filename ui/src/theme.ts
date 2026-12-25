// Light, dark or as Windows is set; the colours themselves follow "color-scheme" (style.css).
export type Theme = "system" | "dark" | "light";

export const theme = (): Theme => {
  const kept = localStorage.getItem("theme");
  return kept === "dark" || kept === "light" ? kept : "system";
};

export const applyTheme = (next: Theme) => {
  localStorage.setItem("theme", next);
  document.documentElement.style.colorScheme = next === "system" ? "light dark" : next;
};

applyTheme(theme());
