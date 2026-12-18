/** nos-eye has one theme: dark and monochrome. The class keeps component dark variants on. */
export function applyTheme(): void {
  document.documentElement.classList.add("dark");
  window.localStorage.removeItem("nos-eye-theme");
}
