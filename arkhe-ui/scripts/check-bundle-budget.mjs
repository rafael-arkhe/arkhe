#!/usr/bin/env node
/**
 * Gate de orçamento de bundle sem dependências externas para `dist-app` e
 * `dist-desktop` do `arkhe-ui`.
 *
 * Verifica:
 *   1. O chunk JS de entrada referenciado em `index.html` permanece abaixo dos
 *      limites de tamanho bruto (< 500 kB) e gzip-9.
 *   2. Módulos carregados sob demanda (`TrustRootDrawer`, `GgufWorkbenchView`,
 *      `LegacyAttestationPanel`, `UpdatesView`) não vazam para o chunk de entrada.
 *   3. Nenhum chunk JS em `assets/` contém `DEMO_OVB_BASE64` ou o cabeçalho
 *      base64 do pacote `demo.ovb`.
 *   4. O ativo binário `demo-*.ovb` e o chunk `vendor-*.js` estão presentes em
 *      `assets/`.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');

export const DEFAULT_BUDGET = Object.freeze({
  maxEntryRawBytes: 500_000,
  maxEntryGzipBytes: 150_000,
  forbiddenEntryMarkers: Object.freeze([
    'TrustRootDrawer',
    'trust-root-drawer-root',
    'GgufWorkbenchView',
    'gguf-workbench',
    'LegacyAttestationPanel',
    'legacy-attestation-report',
    'UpdatesView',
    'updates-view',
  ]),
  forbiddenAnyJsMarkers: Object.freeze(['DEMO_OVB_BASE64', 'UEsDBBQAAAAIAAAAIQASf753']),
  minOvbBytes: 10_000,
  maxOvbBytes: 100_000,
});

/**
 * Extrai o caminho relativo do chunk JS de entrada a partir de `index.html`.
 * @param {string} indexHtml
 * @returns {string | null}
 */
export function extractEntryScriptPath(indexHtml) {
  const scriptRe = /<script\b[^>]*\btype=["']module["'][^>]*\bsrc=["']([^"']+\.js)["'][^>]*>/i;
  const match = indexHtml.match(scriptRe);
  if (!match) return null;
  return match[1].replace(/^\/+/, '');
}

/**
 * Remove referências benignas de code-splitting geradas pelo Vite/React.lazy
 * (caminhos de chunks `assets/<Nome>-<hash>.js` e shims `default: mod.<Nome>`)
 * para que a verificação de módulos excluídos detecte apenas código embutido
 * estaticamente no chunk de entrada.
 * @param {string} source
 * @returns {string}
 */
export function stripLazyImportReferences(source) {
  return source
    .replace(/(?:assets\/|\.\/)[A-Za-z0-9_-]+-[A-Za-z0-9_-]+\.js/g, '__LAZY_CHUNK_PATH__')
    .replace(
      /\bdefault\s*:\s*[A-Za-z_$][\w$]*\.(?:TrustRootDrawer|GgufWorkbenchView|LegacyAttestationPanel|UpdatesView)\b/g,
      'default:__LAZY_EXPORT__',
    );
}

/**
 * Valida o contrato de Lighthouse CI (`lighthouserc.json`) e o script
 * `check:lhci` em `package.json` do `arkhe-ui`.
 * @param {string} [rootDir]
 * @returns {string[]}
 */
export function validateLhciContract(rootDir = ROOT_DIR) {
  /** @type {string[]} */
  const lhciErrors = [];
  const lhciPath = path.join(rootDir, 'lighthouserc.json');
  if (!existsSync(lhciPath)) {
    lhciErrors.push(`Arquivo lighthouserc.json ausente em ${rootDir}`);
  } else {
    let config;
    try {
      config = JSON.parse(readFileSync(lhciPath, 'utf8'));
    } catch (err) {
      lhciErrors.push(
        `lighthouserc.json inválido em ${rootDir}: ${err instanceof Error ? err.message : String(err)}`,
      );
      config = null;
    }

    if (config) {
      const staticDistDir = config?.ci?.collect?.staticDistDir;
      if (staticDistDir !== './dist-app') {
        lhciErrors.push(
          `lighthouserc.json deve declarar ci.collect.staticDistDir === "./dist-app" (atual: ${JSON.stringify(staticDistDir)})`,
        );
      }

      const assertions = config?.ci?.assert?.assertions;
      if (!assertions || typeof assertions !== 'object') {
        lhciErrors.push('lighthouserc.json deve declarar ci.assert.assertions');
      } else {
        const [lcpLevel, lcpOpts] = assertions['largest-contentful-paint'] ?? [];
        if (lcpLevel !== 'error' || !(lcpOpts?.maxNumericValue <= 2500)) {
          lhciErrors.push(
            'lighthouserc.json deve exigir largest-contentful-paint <= 2500ms com nível "error"',
          );
        }

        const [clsLevel, clsOpts] = assertions['cumulative-layout-shift'] ?? [];
        if (clsLevel !== 'error' || !(clsOpts?.maxNumericValue <= 0.1)) {
          lhciErrors.push(
            'lighthouserc.json deve exigir cumulative-layout-shift <= 0.1 com nível "error"',
          );
        }

        const [fidLevel, fidOpts] = assertions['max-potential-fid'] ?? [];
        if (fidLevel !== 'error' || !(fidOpts?.maxNumericValue <= 200)) {
          lhciErrors.push(
            'lighthouserc.json deve exigir max-potential-fid <= 200ms com nível "error"',
          );
        }

        const [seoLevel, seoOpts] = assertions['categories:seo'] ?? [];
        if (seoLevel !== 'error' || !(seoOpts?.minScore >= 0.9)) {
          lhciErrors.push('lighthouserc.json deve exigir categories:seo >= 0.9 com nível "error"');
        }
      }
    }
  }

  const pkgPath = path.join(rootDir, 'package.json');
  if (!existsSync(pkgPath)) {
    lhciErrors.push(`Arquivo package.json ausente em ${rootDir}`);
  } else {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      const checkLhci = pkg?.scripts?.['check:lhci'];
      if (typeof checkLhci !== 'string' || !checkLhci.includes('lighthouserc.json')) {
        lhciErrors.push(
          'package.json deve declarar script "check:lhci" referenciando lighthouserc.json',
        );
      }
      const lhciCliVersion = pkg?.devDependencies?.['@lhci/cli'];
      if (
        typeof lhciCliVersion !== 'string' ||
        !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(lhciCliVersion.trim())
      ) {
        lhciErrors.push(
          `package.json deve pinar "@lhci/cli" com versão exata em devDependencies (atual: ${JSON.stringify(lhciCliVersion)})`,
        );
      }
    } catch (err) {
      lhciErrors.push(
        `package.json inválido em ${rootDir}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return lhciErrors;
}

/**
 * Valida metadados de SEO técnico (`canonical`, OpenGraph, Twitter Cards,
 * `robots.txt` com `Sitemap:`, `sitemap.xml` e contrato `lighthouserc.json`)
 * no diretório de saída web (`dist-app`).
 * @param {string} resolvedDistDir
 * @param {string} indexHtml
 * @param {string} [rootDir]
 * @returns {string[]}
 */
export function validateSeoMetadata(resolvedDistDir, indexHtml, rootDir = ROOT_DIR) {
  /** @type {string[]} */
  const seoErrors = [];
  const requiredTags = [
    {
      label: '<link rel="canonical">',
      re: /<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["'][^"']+["'][^>]*>/i,
    },
    {
      label: '<meta property="og:title">',
      re: /<meta\b[^>]*\bproperty=["']og:title["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    },
    {
      label: '<meta property="og:description">',
      re: /<meta\b[^>]*\bproperty=["']og:description["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    },
    {
      label: '<meta property="og:type">',
      re: /<meta\b[^>]*\bproperty=["']og:type["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    },
    {
      label: '<meta name="twitter:card">',
      re: /<meta\b[^>]*\bname=["']twitter:card["'][^>]*\bcontent=["'][^"']+["'][^>]*>/i,
    },
  ];

  for (const { label, re } of requiredTags) {
    if (!re.test(indexHtml)) {
      seoErrors.push(`Tag de SEO obrigatória ausente em index.html: ${label}`);
    }
  }

  const robotsPath = path.join(resolvedDistDir, 'robots.txt');
  if (!existsSync(robotsPath)) {
    seoErrors.push(`Arquivo robots.txt ausente em ${resolvedDistDir}`);
  } else {
    const robotsTxt = readFileSync(robotsPath, 'utf8');
    if (!/User-agent:/i.test(robotsTxt)) {
      seoErrors.push(
        `Arquivo robots.txt inválido em ${resolvedDistDir}: diretiva User-agent ausente`,
      );
    }
    if (!/^\s*Sitemap:\s*https?:\/\/\S+/im.test(robotsTxt)) {
      seoErrors.push(
        `Arquivo robots.txt inválido em ${resolvedDistDir}: diretiva Sitemap: ausente`,
      );
    }
  }

  const sitemapPath = path.join(resolvedDistDir, 'sitemap.xml');
  if (!existsSync(sitemapPath)) {
    seoErrors.push(`Arquivo sitemap.xml ausente em ${resolvedDistDir}`);
  } else {
    const sitemapXml = readFileSync(sitemapPath, 'utf8');
    if (!/<urlset\b/i.test(sitemapXml)) {
      seoErrors.push(`Arquivo sitemap.xml inválido em ${resolvedDistDir}: tag <urlset> ausente`);
    }
    if (!/<loc>https?:\/\/[^<]+<\/loc>/i.test(sitemapXml)) {
      seoErrors.push(`Arquivo sitemap.xml inválido em ${resolvedDistDir}: tag <loc> ausente`);
    }
  }

  seoErrors.push(...validateLhciContract(rootDir));

  return seoErrors;
}

/**
 * Valida o orçamento de bundle de um diretório de saída do Vite (`dist-app` ou `dist-desktop`).
 * @param {string} distDir
 * @param {{
 *   maxEntryRawBytes?: number,
 *   maxEntryGzipBytes?: number,
 *   forbiddenEntryMarkers?: readonly string[],
 *   forbiddenAnyJsMarkers?: readonly string[],
 *   minOvbBytes?: number,
 *   maxOvbBytes?: number,
 *   checkSeo?: boolean,
 *   rootDir?: string,
 * }} [options]
 */
export function validateBundleBudget(distDir, options = {}) {
  const maxEntryRawBytes = options.maxEntryRawBytes ?? DEFAULT_BUDGET.maxEntryRawBytes;
  const maxEntryGzipBytes = options.maxEntryGzipBytes ?? DEFAULT_BUDGET.maxEntryGzipBytes;
  const forbiddenEntryMarkers =
    options.forbiddenEntryMarkers ?? DEFAULT_BUDGET.forbiddenEntryMarkers;
  const forbiddenAnyJsMarkers =
    options.forbiddenAnyJsMarkers ?? DEFAULT_BUDGET.forbiddenAnyJsMarkers;
  const minOvbBytes = options.minOvbBytes ?? DEFAULT_BUDGET.minOvbBytes;
  const maxOvbBytes = options.maxOvbBytes ?? DEFAULT_BUDGET.maxOvbBytes;

  /** @type {string[]} */
  const errors = [];
  const resolvedDistDir = path.resolve(distDir);
  const checkSeo = options.checkSeo ?? path.basename(resolvedDistDir) === 'dist-app';
  const indexHtmlPath = path.join(resolvedDistDir, 'index.html');
  const assetsDir = path.join(resolvedDistDir, 'assets');

  if (!existsSync(indexHtmlPath)) {
    return {
      ok: false,
      distDir: resolvedDistDir,
      entryFile: null,
      entryRawBytes: 0,
      entryGzipBytes: 0,
      vendorFile: null,
      ovbFile: null,
      ovbBytes: 0,
      errors: [`index.html ausente em ${resolvedDistDir}`],
    };
  }

  if (!existsSync(assetsDir)) {
    return {
      ok: false,
      distDir: resolvedDistDir,
      entryFile: null,
      entryRawBytes: 0,
      entryGzipBytes: 0,
      vendorFile: null,
      ovbFile: null,
      ovbBytes: 0,
      errors: [`Diretório assets/ ausente em ${resolvedDistDir}`],
    };
  }

  const indexHtml = readFileSync(indexHtmlPath, 'utf8');
  if (checkSeo) {
    errors.push(...validateSeoMetadata(resolvedDistDir, indexHtml, options.rootDir ?? ROOT_DIR));
  }
  const entryRelPath = extractEntryScriptPath(indexHtml);
  let entryFile = null;
  let entryRawBytes = 0;
  let entryGzipBytes = 0;

  if (!entryRelPath) {
    errors.push(`Script module de entrada não encontrado em ${indexHtmlPath}`);
  } else {
    const entryAbsPath = path.join(resolvedDistDir, entryRelPath);
    if (!existsSync(entryAbsPath)) {
      errors.push(`Chunk JS de entrada ausente: ${entryRelPath}`);
    } else {
      entryFile = path.basename(entryAbsPath);
      const entryBuf = readFileSync(entryAbsPath);
      const entrySource = entryBuf.toString('utf8');
      entryRawBytes = entryBuf.length;
      entryGzipBytes = gzipSync(entryBuf, { level: 9 }).length;

      if (entryRawBytes > maxEntryRawBytes) {
        errors.push(
          `Chunk de entrada ${entryFile} excede o limite bruto: ${entryRawBytes} B > ${maxEntryRawBytes} B`,
        );
      }

      if (entryGzipBytes > maxEntryGzipBytes) {
        errors.push(
          `Chunk de entrada ${entryFile} excede o limite gzip-9: ${entryGzipBytes} B > ${maxEntryGzipBytes} B`,
        );
      }

      const sanitizedEntrySource = stripLazyImportReferences(entrySource);
      for (const marker of forbiddenEntryMarkers) {
        if (sanitizedEntrySource.includes(marker)) {
          errors.push(`Chunk de entrada ${entryFile} contém módulo excluído: "${marker}"`);
        }
      }
    }
  }

  const assetFiles = readdirSync(assetsDir).sort();
  const jsFiles = assetFiles.filter((name) => name.endsWith('.js'));
  for (const jsName of jsFiles) {
    const jsSource = readFileSync(path.join(assetsDir, jsName), 'utf8');
    for (const marker of forbiddenAnyJsMarkers) {
      if (jsSource.includes(marker)) {
        errors.push(`Chunk JS ${jsName} contém fixture base64 proibido: "${marker}"`);
      }
    }
  }

  const vendorFile = jsFiles.find((name) => /^vendor[-.].+\.js$/.test(name)) ?? null;
  if (!vendorFile) {
    errors.push(`Chunk vendor-*.js ausente em ${assetsDir}`);
  }

  const ovbFile = assetFiles.find((name) => /^demo[-.].+\.ovb$/.test(name)) ?? null;
  let ovbBytes = 0;
  if (!ovbFile) {
    errors.push(`Ativo binário demo-*.ovb ausente em ${assetsDir}`);
  } else {
    const ovbBuf = readFileSync(path.join(assetsDir, ovbFile));
    ovbBytes = ovbBuf.length;
    const hasZipMagic =
      ovbBuf.length >= 4 &&
      ovbBuf[0] === 0x50 &&
      ovbBuf[1] === 0x4b &&
      ovbBuf[2] === 0x03 &&
      ovbBuf[3] === 0x04;
    if (!hasZipMagic) {
      errors.push(`Ativo ${ovbFile} não possui cabeçalho ZIP válido (PK\\x03\\x04)`);
    }
    if (ovbBytes < minOvbBytes || ovbBytes > maxOvbBytes) {
      errors.push(
        `Ativo ${ovbFile} fora da faixa esperada: ${ovbBytes} B (esperado ${minOvbBytes}..${maxOvbBytes} B)`,
      );
    }
  }

  return {
    ok: errors.length === 0,
    distDir: resolvedDistDir,
    entryFile,
    entryRawBytes,
    entryGzipBytes,
    vendorFile,
    ovbFile,
    ovbBytes,
    errors,
  };
}

function main() {
  const args = process.argv.slice(2);
  const targets =
    args.length > 0
      ? args.map((arg) => path.resolve(process.cwd(), arg))
      : [path.join(ROOT_DIR, 'dist-app'), path.join(ROOT_DIR, 'dist-desktop')];

  let failed = false;
  for (const target of targets) {
    const label = path.relative(ROOT_DIR, target) || target;
    const result = validateBundleBudget(target);
    if (!result.ok) {
      failed = true;
      console.error(`[check:bundle-budget] FALHA em ${label}:`);
      for (const err of result.errors) {
        console.error(`  - ${err}`);
      }
    } else {
      console.log(
        `[check:bundle-budget] OK ${label}: entry=${result.entryFile} (${result.entryRawBytes} B raw / ${result.entryGzipBytes} B gzip-9), vendor=${result.vendorFile}, ovb=${result.ovbFile} (${result.ovbBytes} B)`,
      );
    }
  }

  if (failed) {
    process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
