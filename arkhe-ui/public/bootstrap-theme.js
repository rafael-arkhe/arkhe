/**
 * Inicialização estática de idioma (`arkhe-locale`) e tema (`arkhe-theme`)
 * para `index.html`, compatível com CSP estrito (`script-src 'self'`).
 */
(() => {
  try {
    const storedLocale = window.localStorage.getItem('arkhe-locale');
    const resolvedLocale =
      storedLocale === 'pt-BR' || storedLocale === 'pt-PT' || storedLocale === 'en'
        ? storedLocale
        : 'pt-BR';
    const titles = {
      'pt-BR': 'Arkhe — Verificação de atestações',
      'pt-PT': 'Arkhe — Verificação de atestações',
      en: 'Arkhe — Attestation verification',
    };
    document.documentElement.lang = resolvedLocale;
    document.title = titles[resolvedLocale];
  } catch {
    document.documentElement.lang = 'pt-BR';
  }
  try {
    const stored = window.localStorage.getItem('arkhe-theme');
    const prefersLight =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: light)').matches;
    const resolved =
      stored === 'light' || stored === 'dark' ? stored : prefersLight ? 'light' : 'dark';
    document.documentElement.dataset.theme = resolved;
  } catch {
    if (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: light)').matches
    ) {
      document.documentElement.dataset.theme = 'light';
    }
  }
})();
