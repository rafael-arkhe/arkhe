import type * as React from 'react';

/**
 * Marca um segmento inline de texto noutro idioma humano com o atributo BCP 47
 * `lang` (WCAG 2.2 SC 3.1.2 — Language of Parts / Technique H58).
 *
 * Limitações de tecnologia de apoio: os leitores de ecrã só alternam a voz
 * para o idioma declarado quando existe uma voz instalada para esse idioma, e
 * o comportamento em tooltips `title` varia entre navegadores e tecnologias de
 * apoio.
 */
export type LangTextProps = Omit<React.ComponentPropsWithRef<'span'>, 'lang'> & {
  /** Etiqueta de idioma BCP 47 obrigatória (ex.: `"en"`, `"pt-PT"`). */
  lang: string;
};

export function LangText({ lang, children, ...props }: LangTextProps) {
  return (
    <span data-slot="lang-text" lang={lang} {...props}>
      {children}
    </span>
  );
}
