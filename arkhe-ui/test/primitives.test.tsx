import axe from 'axe-core';
import { act, createRef } from 'react';
import { describe, expect, it, vi } from 'vitest';

import {
  AlertBanner,
  alertBannerVariants,
  Badge,
  Button,
  badgeVariants,
  buttonVariants,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  type CardTitleProps,
  cardVariants,
  FileDropzone,
  fileDropzoneVariants,
  HeadingLevelProvider,
  type HeadingTag,
  IconButton,
  Input,
  iconButtonVariants,
  inputVariants,
  LangText,
  LiveAnnouncerProvider,
  SegmentedControl,
  SegmentedControlItem,
  Select,
  segmentedControlItemVariants,
  segmentedControlVariants,
  selectVariants,
  Textarea,
  textareaVariants,
  useLiveAnnouncer,
} from '../src/components/primitives';
import {
  ARKHE_AGI_ELEMENT_TAGS,
  ARKHE_AGI_READONLY_ELEMENT_TAGS,
  type ArkheAgiEvidenceCopyDetail,
  ArkheAgiEvidenceInspectorElement,
  type ArkheAgiFailClosedModalElement,
  type ArkheAgiSubmitDetail,
  ArkheAgiTopBarElement,
  registerArkheElements,
} from '../src/elements';
import { cn } from '../src/lib/cn';
import { click, render } from './render';

function must<T>(value: T | null | undefined): T {
  if (value == null) {
    throw new Error('Expected non-null value in test');
  }
  return value;
}

describe('cn()', () => {
  it('junta classes e resolve conflitos do Tailwind (a última vence)', () => {
    expect(cn('p-2', 'p-4')).toBe('p-4');
    expect(cn('text-sm', false && 'hidden', undefined, 'font-medium')).toBe('text-sm font-medium');
  });
});

describe('Button', () => {
  it('renderiza com data-slot e defaults (type=button evita submit acidental)', () => {
    const { container } = render(<Button>Guardar</Button>);
    const el = must(container.querySelector('[data-slot="button"]'));
    expect(el.tagName).toBe('BUTTON');
    expect(el.getAttribute('type')).toBe('button');
    expect(el.getAttribute('data-variant')).toBe('primary');
    expect(el.getAttribute('data-size')).toBe('md');
  });

  it('expõe as quatro variantes com fundos/rotulos distintos', () => {
    const seen = new Set<string>();
    for (const variant of ['primary', 'secondary', 'ghost', 'destructive'] as const) {
      const { container } = render(<Button variant={variant}>x</Button>);
      const cls = must(container.querySelector('[data-slot="button"]')).className;
      seen.add(cls);
      expect(cls).toBe(buttonVariants({ variant }));
    }
    expect(seen.size).toBe(4);
  });

  it('expõe os quatro tamanhos', () => {
    for (const size of ['sm', 'md', 'lg', 'icon'] as const) {
      const { container } = render(<Button size={size}>x</Button>);
      expect(container.querySelector('[data-slot="button"]')?.getAttribute('data-size')).toBe(size);
    }
  });

  it('inclui contorno de foco visível nativo sem outline-none', () => {
    const cls = buttonVariants({ variant: 'primary' });
    expect(cls).toContain('focus-ring');
    expect(cls).not.toContain('outline-none');
    expect(cls).not.toContain('focus-visible:ring-2');
  });

  it('usa contorno de controle opaco na variante secondary (SC 1.4.11)', () => {
    expect(buttonVariants({ variant: 'secondary' })).toContain('border-border-control');
  });

  it('permite override de className (tailwind-merge) sem perder o anel de foco', () => {
    const { container } = render(<Button className="px-8">x</Button>);
    const cls = container.querySelector('[data-slot="button"]')?.className;
    expect(cls).toContain('px-8');
    expect(cls).not.toContain('px-4');
    expect(cls).toContain('focus-ring');
  });

  it('encaminha o ref para o elemento nativo', () => {
    const ref = createRef<HTMLButtonElement>();
    render(<Button ref={ref}>x</Button>);
    expect(ref.current).toBeInstanceOf(HTMLButtonElement);
  });

  it('dispara onClick quando activo e NÃO dispara quando disabled', () => {
    const onClick = vi.fn();
    const first = render(<Button onClick={onClick}>x</Button>);
    click(must(first.container.querySelector('[data-slot="button"]')));
    expect(onClick).toHaveBeenCalledTimes(1);

    const onClickDisabled = vi.fn();
    const second = render(
      <Button onClick={onClickDisabled} disabled>
        x
      </Button>,
    );
    const el = second.container.querySelector('[data-slot="button"]') as HTMLButtonElement;
    expect(el.disabled).toBe(true);
    click(el);
    expect(onClickDisabled).not.toHaveBeenCalled();
  });

  it('respeita type explícito', () => {
    const { container } = render(<Button type="submit">x</Button>);
    expect(container.querySelector('[data-slot="button"]')?.getAttribute('type')).toBe('submit');
  });
});

describe('Input', () => {
  it('renderiza com data-slot e default type=text', () => {
    const { container } = render(<Input aria-label="nome" />);
    const el = container.querySelector('[data-slot="input"]') as HTMLInputElement;
    expect(el.tagName).toBe('INPUT');
    expect(el.getAttribute('type')).toBe('text');
    expect(el.getAttribute('aria-label')).toBe('nome');
  });

  it('aceita as variantes e tamanhos, e o tamanho vence a base', () => {
    const heightBySize = { sm: 'h-8', md: 'h-9', lg: 'h-11' } as const;
    const paddingBySize = { sm: 'px-2', md: 'px-3', lg: 'px-4' } as const;

    for (const variant of ['default', 'strong'] as const) {
      for (const size of ['sm', 'md', 'lg'] as const) {
        const { container } = render(<Input variant={variant} size={size} aria-label="x" />);
        const el = must(container.querySelector('[data-slot="input"]'));

        expect(el.getAttribute('data-variant')).toBe(variant);
        expect(el.getAttribute('data-size')).toBe(size);

        // O que o componente aplica é o resultado já passado por tailwind-merge.
        expect(el.className).toBe(cn(inputVariants({ variant, size })));
        expect(el.className).toContain(heightBySize[size]);
        expect(el.className).toContain(paddingBySize[size]);
        expect(el.className).toContain(
          variant === 'default' ? 'border-border-control' : 'border-border-control-strong',
        );
      }
    }
  });

  it('cada tamanho produz exactamente uma padding horizontal (sem merges ambíguos)', () => {
    for (const size of ['sm', 'md', 'lg'] as const) {
      const { container } = render(<Input size={size} aria-label="x" />);
      const cls = must(container.querySelector('[data-slot="input"]')).className;
      expect(cls.match(/\bpx-\d/g) ?? []).toHaveLength(1);
    }
  });

  it('comunica o estado inválido por aria-invalid (não só por cor)', () => {
    const { container } = render(<Input aria-label="x" aria-invalid="true" />);
    const el = must(container.querySelector('[data-slot="input"]'));
    expect(el.getAttribute('aria-invalid')).toBe('true');
    expect(el.className).toContain('focus-ring');
    expect(el.className).not.toContain('outline-none');
    expect(el.className).toContain('aria-invalid:border-danger');
    expect(el.className).toContain('aria-invalid:outline-danger');
  });

  it('aceita valor controlado', () => {
    const { container } = render(<Input aria-label="x" value="arkhe" readOnly />);
    expect((container.querySelector('[data-slot="input"]') as HTMLInputElement).value).toBe(
      'arkhe',
    );
  });
});

describe('Textarea', () => {
  it('renderiza com data-slot e defaults (rows=4, variant=default, size=md)', () => {
    const { container } = render(<Textarea aria-label="payload" />);
    const el = container.querySelector('[data-slot="textarea"]') as HTMLTextAreaElement;
    expect(el.tagName).toBe('TEXTAREA');
    expect(el.getAttribute('rows')).toBe('4');
    expect(el.getAttribute('data-variant')).toBe('default');
    expect(el.getAttribute('data-size')).toBe('md');
    expect(el.getAttribute('aria-label')).toBe('payload');
  });

  it('aceita variantes e tamanhos com padding sem conflitos', () => {
    const paddingBySize = { sm: 'px-2', md: 'px-3', lg: 'px-4' } as const;

    for (const variant of ['default', 'strong'] as const) {
      for (const size of ['sm', 'md', 'lg'] as const) {
        const { container } = render(<Textarea variant={variant} size={size} aria-label="x" />);
        const el = must(container.querySelector('[data-slot="textarea"]'));
        expect(el.getAttribute('data-variant')).toBe(variant);
        expect(el.getAttribute('data-size')).toBe(size);
        expect(el.className).toBe(cn(textareaVariants({ variant, size })));
        expect(el.className).toContain(paddingBySize[size]);
        expect(el.className).toContain(
          variant === 'default' ? 'border-border-control' : 'border-border-control-strong',
        );
      }
    }
  });

  it('comunica o estado inválido por aria-invalid e mantém focus-ring sem outline-none', () => {
    const { container } = render(<Textarea aria-label="x" aria-invalid="true" />);
    const el = must(container.querySelector('[data-slot="textarea"]'));
    expect(el.getAttribute('aria-invalid')).toBe('true');
    expect(el.className).toContain('focus-ring');
    expect(el.className).not.toContain('outline-none');
    expect(el.className).toContain('aria-invalid:border-danger');
    expect(el.className).toContain('aria-invalid:outline-danger');
  });

  it('encaminha o ref e aceita valor controlado multilinha', () => {
    const ref = createRef<HTMLTextAreaElement>();
    const { container } = render(
      <Textarea ref={ref} aria-label="json" value={'{\n  "ok": true\n}'} readOnly />,
    );
    expect(ref.current).toBeInstanceOf(HTMLTextAreaElement);
    expect((container.querySelector('[data-slot="textarea"]') as HTMLTextAreaElement).value).toBe(
      '{\n  "ok": true\n}',
    );
  });
});

describe('IconButton', () => {
  it('exige e aplica aria-label como nome acessível', () => {
    const { container } = render(<IconButton aria-label="Fechar">×</IconButton>);
    const el = must(container.querySelector('[data-slot="icon-button"]'));
    expect(el.getAttribute('aria-label')).toBe('Fechar');
    expect(el.getAttribute('type')).toBe('button');
    expect(el.getAttribute('data-variant')).toBe('ghost');
  });

  it('garante alvo mínimo de 24px em todos os tamanhos (SC 2.5.8)', () => {
    for (const size of ['sm', 'md', 'lg'] as const) {
      const { container } = render(<IconButton aria-label="x" size={size} />);
      const el = must(container.querySelector('[data-slot="icon-button"]'));
      expect(el.className).toBe(iconButtonVariants({ variant: 'ghost', size }));
      expect(el.className).toMatch(/size-(6|8|10)/);
    }
  });

  it('expõe as variantes', () => {
    for (const variant of ['primary', 'secondary', 'ghost', 'destructive'] as const) {
      const { container } = render(<IconButton aria-label="x" variant={variant} />);
      const el = must(container.querySelector('[data-slot="icon-button"]'));
      expect(el.getAttribute('data-variant')).toBe(variant);
      expect(el.className).toContain('focus-ring');
      expect(el.className).not.toContain('outline-none');
    }
    expect(iconButtonVariants({ variant: 'secondary' })).toContain('border-border-control');
  });
});

describe('Badge', () => {
  it('renderiza os quatro estados de verificação', () => {
    for (const status of ['verified', 'partial', 'pending', 'error'] as const) {
      const { container } = render(<Badge status={status}>{status}</Badge>);
      const el = must(container.querySelector('[data-slot="badge"]'));
      expect(el.tagName).toBe('SPAN');
      expect(el.getAttribute('data-status')).toBe(status);
      expect(el.textContent).toBe(status);
      expect(el.className).toBe(badgeVariants({ status }));
    }
  });

  it('default é pending', () => {
    const { container } = render(<Badge>—</Badge>);
    expect(container.querySelector('[data-slot="badge"]')?.getAttribute('data-status')).toBe(
      'pending',
    );
  });

  it('o estado é também textual, não só cromático (SC 1.4.1)', () => {
    const { container } = render(<Badge status="verified">verificado</Badge>);
    expect(container.textContent).toContain('verificado');
  });

  it('permite quebra de linha em contentores estreitos sem whitespace-nowrap (SC 1.4.10 / C33)', () => {
    const cls = badgeVariants({ status: 'pending' });
    expect(cls).not.toContain('whitespace-nowrap');
    expect(cls).toContain('whitespace-normal');
    expect(cls).toContain('break-words');
  });
});

describe('Card', () => {
  it('renderiza com sub-partes e data-slot próprios', () => {
    const { container } = render(
      <Card>
        <CardHeader>
          <CardTitle>Arkhe</CardTitle>
          <CardDescription>Fase 1</CardDescription>
        </CardHeader>
        <CardContent>corpo</CardContent>
        <CardFooter>rodapé</CardFooter>
      </Card>,
    );

    expect(container.querySelector('[data-slot="card"]')).not.toBeNull();
    expect(container.querySelector('[data-slot="card-header"]')).not.toBeNull();
    expect(container.querySelector('[data-slot="card-title"]')?.tagName).toBe('H3');
    expect(container.querySelector('[data-slot="card-description"]')?.tagName).toBe('P');
    expect(container.querySelector('[data-slot="card-content"]')).not.toBeNull();
    expect(container.querySelector('[data-slot="card-footer"]')).not.toBeNull();
  });

  it('expõe variantes e paddings', () => {
    for (const variant of ['panel', 'surface', 'interactive'] as const) {
      for (const padding of ['none', 'sm', 'md', 'lg'] as const) {
        const { container } = render(<Card variant={variant} padding={padding} />);
        const el = must(container.querySelector('[data-slot="card"]'));
        expect(el.className).toBe(cardVariants({ variant, padding }));
      }
    }
  });

  it('a variante interactive mostra foco nativo e contorno de controle opaco (SC 1.4.11)', () => {
    const cls = cardVariants({ variant: 'interactive' });
    expect(cls).toContain('border-border-control');
    expect(cls).toContain('hover:border-border-control-strong');
    expect(cls).not.toContain('border-border-default');
    expect(cls).not.toContain('border-border-strong');
    expect(cls).toContain('focus-within:outline-2');
    expect(cls).toContain('focus-within:outline-offset-2');
    expect(cls).toContain('focus-within:outline-focus-ring');
    expect(cls).not.toContain('focus-within:ring-');
  });

  it('CardTitle renderiza a tag pedida em `as` (h1–h6) mantendo data-slot e tipografia', () => {
    const tags: readonly HeadingTag[] = ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'];
    for (const tag of tags) {
      const props: CardTitleProps = { as: tag, children: `Título ${tag}` };
      const { container } = render(
        <Card>
          <CardHeader>
            <CardTitle {...props} />
          </CardHeader>
        </Card>,
      );
      const title = must(container.querySelector('[data-slot="card-title"]'));
      expect(title.tagName).toBe(tag.toUpperCase());
      expect(title.className).toContain('text-base');
      expect(title.className).toContain('leading-tight');
      expect(title.className).toContain('font-semibold');
      expect(title.className).toContain('text-fg');
    }
  });

  it('CardTitle consome HeadingLevelProvider com suporte a aninhamento e override explícito via as', () => {
    const { container } = render(
      <HeadingLevelProvider level={2}>
        <Card>
          <CardHeader>
            <CardTitle data-testid="root-card-title">Nível 2</CardTitle>
          </CardHeader>
          <CardContent>
            <HeadingLevelProvider>
              <Card>
                <CardHeader>
                  <CardTitle data-testid="nested-card-title">Nível 3</CardTitle>
                </CardHeader>
              </Card>
            </HeadingLevelProvider>
            <Card>
              <CardHeader>
                <CardTitle as="h1" data-testid="override-card-title">
                  Override H1
                </CardTitle>
              </CardHeader>
            </Card>
          </CardContent>
        </Card>
      </HeadingLevelProvider>,
    );

    expect(container.querySelector('[data-testid="root-card-title"]')?.tagName).toBe('H2');
    expect(container.querySelector('[data-testid="nested-card-title"]')?.tagName).toBe('H3');
    expect(container.querySelector('[data-testid="override-card-title"]')?.tagName).toBe('H1');
  });

  it('passa nas regras axe-core de cabeçalhos quando usado com hierarquia válida', async () => {
    const { container } = render(
      <main>
        <h1>Painel</h1>
        <Card>
          <CardHeader>
            <CardTitle as="h2">Seção</CardTitle>
            <CardDescription>Descrição</CardDescription>
          </CardHeader>
          <CardContent>Conteúdo</CardContent>
        </Card>
      </main>,
    );

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});

describe('Textarea (extras)', () => {
  it('renderiza com data-slot, variantes, tamanhos e paridade de foco/erro com Input', () => {
    for (const variant of ['default', 'strong'] as const) {
      for (const size of ['sm', 'md', 'lg'] as const) {
        const { container } = render(<Textarea variant={variant} size={size} aria-label="json" />);
        const el = container.querySelector('[data-slot="textarea"]') as HTMLTextAreaElement;
        expect(el.tagName).toBe('TEXTAREA');
        expect(el.getAttribute('data-variant')).toBe(variant);
        expect(el.getAttribute('data-size')).toBe(size);
        expect(el.className).toBe(cn(textareaVariants({ variant, size })));
        expect(el.className).toContain('focus-ring');
        expect(el.className).not.toContain('outline-none');
      }
    }
  });

  it('suporta monospace, aria-invalid e encaminhamento de ref', () => {
    const ref = createRef<HTMLTextAreaElement>();
    const { container } = render(
      <Textarea ref={ref} monospace aria-invalid="true" aria-label="json" />,
    );
    const el = must(container.querySelector('[data-slot="textarea"]'));
    expect(ref.current).toBeInstanceOf(HTMLTextAreaElement);
    expect(el.className).toContain('font-mono');
    expect(el.className).toContain('aria-invalid:border-danger');
    expect(el.className).toContain('aria-invalid:outline-danger');
  });
});

describe('FileDropzone', () => {
  it('abre o selector nativo ao clicar ou pressionar Enter / Space', () => {
    const onFilesSelected = vi.fn();
    const { container } = render(
      <FileDropzone
        label="Arraste arquivos"
        description="Apenas .json"
        onFilesSelected={onFilesSelected}
      />,
    );

    const zone = container.querySelector('[data-slot="file-dropzone"]') as HTMLDivElement;
    const input = container.querySelector('[data-slot="file-dropzone-input"]') as HTMLInputElement;
    const clickSpy = vi.spyOn(input, 'click');

    expect(zone.getAttribute('role')).toBe('button');
    expect(zone.getAttribute('tabindex')).toBe('0');
    expect(zone.className).toContain('focus-ring');

    click(zone);
    expect(clickSpy).toHaveBeenCalledTimes(1);

    zone.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    expect(clickSpy).toHaveBeenCalledTimes(2);

    zone.dispatchEvent(new KeyboardEvent('keydown', { key: ' ', bubbles: true }));
    expect(clickSpy).toHaveBeenCalledTimes(3);
  });

  it('encaminha arquivos soltos, aplica estado dragOver e respeita disabled', () => {
    const onFilesSelected = vi.fn();
    const { container } = render(
      <FileDropzone
        label="Arraste arquivos"
        onFilesSelected={onFilesSelected}
        statusAnnouncement="arquivo carregado"
        errorAnnouncement="erro de arquivo"
      />,
    );

    const zone = must(container.querySelector('[data-slot="file-dropzone"]'));
    const file = new File(['{}'], 'attestation.json', { type: 'application/json' });

    const enterEvent = new Event('dragenter', { bubbles: true, cancelable: true });
    act(() => {
      zone.dispatchEvent(enterEvent);
    });
    expect(zone.getAttribute('data-state')).toBe('dragOver');

    const leaveEvent = new Event('dragleave', { bubbles: true, cancelable: true });
    act(() => {
      zone.dispatchEvent(leaveEvent);
    });
    expect(zone.getAttribute('data-state')).toBe('idle');

    const dropEvent = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
    Object.defineProperty(dropEvent, 'dataTransfer', { value: { files: [file] } });
    act(() => {
      zone.dispatchEvent(dropEvent);
    });
    expect(onFilesSelected).toHaveBeenCalledWith([file]);

    expect(
      container.querySelector('[data-slot="file-dropzone-status"]')?.getAttribute('aria-live'),
    ).toBe('polite');
    expect(container.querySelector('[data-slot="file-dropzone-error"]')?.getAttribute('role')).toBe(
      'alert',
    );
    expect(fileDropzoneVariants({ state: 'dragOver' })).toContain('border-brand');

    const disabledCallback = vi.fn();
    const disabledRender = render(
      <FileDropzone label="Desactivado" disabled onFilesSelected={disabledCallback} />,
    );
    const disabledZone = must(
      disabledRender.container.querySelector('[data-slot="file-dropzone"]'),
    );
    expect(disabledZone.getAttribute('data-state')).toBe('disabled');
    expect(disabledZone.getAttribute('tabindex')).toBe('-1');
    disabledZone.dispatchEvent(dropEvent);
    expect(disabledCallback).not.toHaveBeenCalled();
  });

  it('associa o erro de validação ao dropzone via aria-describedby junto com a descrição', () => {
    const { container } = render(
      <FileDropzone
        id="upload-json"
        label="Arraste os arquivos (.json)"
        description="Máx. 5 MB por arquivo"
        invalid
        errorAnnouncement="Arquivo inválido."
        onFilesSelected={() => {}}
      />,
    );

    const zone = container.querySelector('[data-slot="file-dropzone"]');
    const errorEl = container.querySelector('[data-slot="file-dropzone-error"]');
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(errorEl?.id).toBe('upload-json-error');
    expect(zone?.getAttribute('aria-invalid')).toBe('true');
    expect(zone?.getAttribute('aria-describedby')).toBe('upload-json-desc upload-json-error');

    const onlyError = render(
      <FileDropzone
        id="upload-only-err"
        label="Arraste os arquivos"
        invalid
        errorAnnouncement="Formato não suportado."
        onFilesSelected={() => {}}
      />,
    );
    const onlyErrorZone = onlyError.container.querySelector('[data-slot="file-dropzone"]');
    const onlyErrorEl = onlyError.container.querySelector('[data-slot="file-dropzone-error"]');
    expect(onlyErrorEl?.id).toBe('upload-only-err-error');
    expect(onlyErrorZone?.getAttribute('aria-describedby')).toBe('upload-only-err-error');
  });

  it('passa na auditoria axe-core sem elementos interativos aninhados', async () => {
    const { container } = render(
      <FileDropzone
        label="Arraste os arquivos (.json)"
        labelTestId="dropzone-label"
        description="Máx. 5 MB por arquivo"
        buttonLabel={null}
        onFilesSelected={() => {}}
        actions={({ openPicker }) => (
          <Button
            type="button"
            variant="secondary"
            data-testid="dropzone-upload"
            onClick={openPicker}
          >
            Selecionar
          </Button>
        )}
      />,
    );
    const zone = container.querySelector('[data-slot="file-dropzone"]');
    const actionsSlot = container.querySelector('[data-slot="file-dropzone-actions"]');
    const uploadBtn = container.querySelector<HTMLButtonElement>('[data-testid="dropzone-upload"]');
    const input = container.querySelector<HTMLInputElement>('[data-slot="file-dropzone-input"]');
    if (!zone || !actionsSlot || !uploadBtn || !input) {
      throw new Error('Expected FileDropzone elements to be rendered');
    }
    const clickSpy = vi.spyOn(input, 'click');

    expect(container.querySelector('[data-testid="dropzone-label"]')?.textContent).toBe(
      'Arraste os arquivos (.json)',
    );
    expect(zone.contains(actionsSlot)).toBe(false);
    click(uploadBtn);
    expect(clickSpy).toHaveBeenCalledTimes(1);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('suporta a variante horizontal compact mantendo o input nativo fora da ordem de Tab e passando axe', async () => {
    const onFilesSelected = vi.fn();
    const { container } = render(
      <FileDropzone
        size="compact"
        accept=".ovb,.zip,application/zip"
        multiple={false}
        label="Arraste outro arquivo .ovb"
        description="demo.ovb (142 KB · 12 recibos)"
        buttonLabel="Carregar outro .ovb"
        onFilesSelected={onFilesSelected}
      />,
    );

    const zone = container.querySelector('[data-slot="file-dropzone"]') as HTMLDivElement;
    const input = container.querySelector('[data-slot="file-dropzone-input"]') as HTMLInputElement;

    expect(zone.getAttribute('data-size')).toBe('compact');
    expect(zone.className).toContain('sm:flex-row');
    expect(zone.getAttribute('role')).toBe('button');
    expect(zone.getAttribute('tabindex')).toBe('0');

    expect(input.getAttribute('tabindex')).toBe('-1');
    expect(input.getAttribute('aria-hidden')).toBe('true');
    expect(input.className).toContain('hidden');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('LangText', () => {
  it('renderiza um <span> inline com data-slot="lang-text" e atributo lang BCP 47', () => {
    const { container } = render(<LangText lang="en">ROOT VALIDATED</LangText>);
    const el = must(container.querySelector('[data-slot="lang-text"]'));
    expect(el.tagName).toBe('SPAN');
    expect(el.getAttribute('lang')).toBe('en');
    expect(el.textContent).toBe('ROOT VALIDATED');
  });

  it('encaminha ref, className e atributos HTML para o <span>', () => {
    const ref = createRef<HTMLSpanElement>();
    const { container } = render(
      <LangText ref={ref} lang="en-US" className="font-mono" data-testid="en-phrase">
        Constitutional Container Runtime
      </LangText>,
    );
    const el = must(container.querySelector('[data-testid="en-phrase"]'));
    expect(ref.current).toBe(el);
    expect(el.getAttribute('lang')).toBe('en-US');
    expect(el.className).toBe('font-mono');
  });

  it('passa na regra axe-core valid-lang', async () => {
    const { container } = render(
      <p lang="pt-BR">
        Estado: <LangText lang="en">ROOT VALIDATED</LangText>
      </p>,
    );
    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['valid-lang'] },
    });
    expect(results.violations).toEqual([]);
  });
});

function AnnouncerProbe() {
  const { announce, clear } = useLiveAnnouncer();
  return (
    <div>
      <button
        type="button"
        data-testid="announce-polite"
        onClick={() => announce('Verificação concluída', 'polite')}
      >
        Polite
      </button>
      <button
        type="button"
        data-testid="announce-assertive"
        onClick={() => announce('Falha crítica', 'assertive')}
      >
        Assertive
      </button>
      <button type="button" data-testid="clear-all" onClick={() => clear()}>
        Clear
      </button>
    </div>
  );
}

describe('LiveAnnouncerProvider', () => {
  it('monta regiões live persistentes, recria nó interno em anúncios repetidos e limpa sob demanda', () => {
    const { container } = render(
      <LiveAnnouncerProvider>
        <AnnouncerProbe />
      </LiveAnnouncerProvider>,
    );

    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    const assertive = container.querySelector('[data-slot="live-announcer-assertive"]');
    expect(polite?.getAttribute('role')).toBe('status');
    expect(polite?.getAttribute('aria-live')).toBe('polite');
    expect(polite?.getAttribute('aria-atomic')).toBe('true');
    expect(assertive?.getAttribute('role')).toBe('alert');
    expect(assertive?.getAttribute('aria-live')).toBe('assertive');
    expect(assertive?.getAttribute('aria-atomic')).toBe('true');

    const politeBtn = container.querySelector('[data-testid="announce-polite"]');
    const assertiveBtn = container.querySelector('[data-testid="announce-assertive"]');
    const clearBtn = container.querySelector('[data-testid="clear-all"]');
    expect(politeBtn).not.toBeNull();
    expect(assertiveBtn).not.toBeNull();
    expect(clearBtn).not.toBeNull();

    if (politeBtn) click(politeBtn);
    expect(polite?.textContent).toBe('Verificação concluída');
    const firstSpan = polite?.firstElementChild;
    expect(firstSpan).not.toBeNull();

    // Repetição idêntica substitui o <span> interno preservando o contêiner live
    if (politeBtn) click(politeBtn);
    expect(container.querySelector('[data-slot="live-announcer-polite"]')).toBe(polite);
    expect(polite?.firstElementChild).not.toBe(firstSpan);
    expect(polite?.textContent).toBe('Verificação concluída');

    if (assertiveBtn) click(assertiveBtn);
    expect(assertive?.textContent).toBe('Falha crítica');

    if (clearBtn) click(clearBtn);
    expect(polite?.textContent).toBe('');
    expect(assertive?.textContent).toBe('');
  });

  it('degrada com segurança fora de LiveAnnouncerProvider sem lançar exceções', () => {
    const { container } = render(<AnnouncerProbe />);
    const politeBtn = container.querySelector('[data-testid="announce-polite"]');
    expect(politeBtn).not.toBeNull();
    expect(() => {
      if (politeBtn) click(politeBtn);
    }).not.toThrow();
  });
});

describe('Select', () => {
  it('renderiza com data-slot, borda de controle opaca e passa axe-core', async () => {
    const ref = createRef<HTMLSelectElement>();
    const { container } = render(
      <Select ref={ref} aria-label="Perfil" size="sm" defaultValue="prod">
        <option value="prod">Production</option>
        <option value="staging">Staging</option>
      </Select>,
    );
    const el = must(container.querySelector('[data-slot="select"]')) as HTMLSelectElement;
    expect(el.tagName).toBe('SELECT');
    expect(ref.current).toBe(el);
    expect(el.getAttribute('data-variant')).toBe('default');
    expect(el.getAttribute('data-size')).toBe('sm');
    expect(el.className).toBe(cn(selectVariants({ variant: 'default', size: 'sm' })));
    expect(el.className).toContain('border-border-control');
    expect(el.className).toContain('focus-ring');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('SegmentedControl', () => {
  it('expõe fieldset acessível, aria-pressed e borda de controle opaca', async () => {
    const onSelect = vi.fn();
    const { container } = render(
      <SegmentedControl aria-label="Filtrar recibos">
        <SegmentedControlItem pressed onClick={() => onSelect('all')}>
          Todos (3)
        </SegmentedControlItem>
        <SegmentedControlItem pressed={false} onClick={() => onSelect('failed')}>
          Falhos (1)
        </SegmentedControlItem>
      </SegmentedControl>,
    );

    const group = must(container.querySelector('[data-slot="segmented-control"]'));
    expect(group.tagName).toBe('FIELDSET');
    expect(group.className).toBe(cn(segmentedControlVariants()));
    expect(group.className).toContain('border-border-control');

    const items = container.querySelectorAll<HTMLButtonElement>(
      '[data-slot="segmented-control-item"]',
    );
    expect(items).toHaveLength(2);
    expect(items[0]?.getAttribute('aria-pressed')).toBe('true');
    expect(items[0]?.getAttribute('data-state')).toBe('active');
    expect(items[0]?.className).toBe(cn(segmentedControlItemVariants({ size: 'sm' })));
    expect(items[1]?.getAttribute('aria-pressed')).toBe('false');
    expect(items[1]?.getAttribute('data-state')).toBe('inactive');

    click(must(items[1]));
    expect(onSelect).toHaveBeenCalledWith('failed');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('AlertBanner', () => {
  it('renderiza tons semânticos com role acessível, título, ação e passa axe-core', async () => {
    const onAction = vi.fn();
    const { container } = render(
      <AlertBanner
        tone="warning"
        role="alert"
        title="Assinante fora do Trust Root"
        action={
          <Button variant="secondary" size="sm" onClick={onAction}>
            Gerir Trust Roots
          </Button>
        }
      >
        <p>Chave pública não autorizada no perfil atual.</p>
      </AlertBanner>,
    );

    const banner = must(container.querySelector('[data-slot="alert-banner"]'));
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.getAttribute('data-tone')).toBe('warning');
    expect(banner.className).toBe(cn(alertBannerVariants({ tone: 'warning' })));
    expect(banner.textContent).toContain('Assinante fora do Trust Root');

    const actionBtn = must(banner.querySelector('button'));
    click(actionBtn);
    expect(onAction).toHaveBeenCalledTimes(1);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('Custom Elements AGI somente leitura (arkhe-agi-top-bar e arkhe-agi-evidence-inspector)', () => {
  it('registra os 2 Custom Elements somente leitura sem expor tags individuais de modais mutáveis', () => {
    registerArkheElements();

    expect(ARKHE_AGI_READONLY_ELEMENT_TAGS).toEqual([
      'arkhe-agi-top-bar',
      'arkhe-agi-evidence-inspector',
    ]);
    expect(customElements.get('arkhe-agi-top-bar')).toBe(ArkheAgiTopBarElement);
    expect(customElements.get('arkhe-agi-evidence-inspector')).toBe(
      ArkheAgiEvidenceInspectorElement,
    );
    expect(customElements.get('arkhe-agi-dispatch-action')).toBeUndefined();
    expect(customElements.get('arkhe-agi-containment-control')).toBeUndefined();
    expect(customElements.get('arkhe-agi-model-promotion')).toBeUndefined();
  });

  it('arkhe-agi-top-bar aplica defaults fail-closed, reage a atributos e passa axe-core', async () => {
    registerArkheElements();
    const host = document.createElement('div');
    const bar = document.createElement('arkhe-agi-top-bar');
    host.appendChild(bar);
    document.body.appendChild(host);

    try {
      const section = must(bar.shadowRoot?.querySelector('section'));
      expect(section.getAttribute('data-mode')).toBe('readonly');
      expect(section.getAttribute('data-tau-state')).toBe('HOLD');
      expect(section.getAttribute('data-freeze-gate')).toBe('NOT_AUTHORIZED');
      expect(section.textContent).toContain('Somente leitura');
      expect(section.textContent).toContain('tau: HOLD (HIPÓTESE)');
      expect(section.textContent).toContain('Freeze Gate: NOT_AUTHORIZED');
      expect(section.textContent).toContain('Simulação ≠ Autoridade · Sem autoridade de segurança');
      expect(section.textContent).toContain('Runtime: local:offline');
      expect(bar.shadowRoot?.querySelectorAll('button').length).toBe(0);

      bar.setAttribute('tau', 'VERIFIED');
      bar.setAttribute('runtime-status', 'preflight:v23 · release · c2pa:local');
      bar.setAttribute('spec-version', 'Arkhe Preflight v23');

      const updated = must(bar.shadowRoot?.querySelector('section'));
      expect(updated.getAttribute('data-tau-state')).toBe('VERIFIED');
      expect(updated.textContent).toContain('tau: VERIFIED (CONFIRMADO)');
      expect(updated.textContent).toContain('Runtime: preflight:v23 · release · c2pa:local');

      bar.setAttribute('tau', 'valor-desconhecido');
      expect(bar.shadowRoot?.querySelector('section')?.getAttribute('data-tau-state')).toBe(
        'INVALID',
      );

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);
    } finally {
      host.remove();
    }
  });

  it('arkhe-agi-evidence-inspector renderiza recibo JCS somente leitura, copia com feedback aria-live e passa axe-core', async () => {
    registerArkheElements();
    const writeText = vi.fn().mockResolvedValue(undefined);
    const originalClipboard = navigator.clipboard;
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const host = document.createElement('div');
    const inspector = document.createElement('arkhe-agi-evidence-inspector');
    inspector.setAttribute('evidence-id', 'preflight-ev-01');
    inspector.setAttribute('title', 'Evidência Preflight');
    inspector.setAttribute('kind', 'preflight.receipt.jcs.v1');
    inspector.setAttribute('tau', 'VERIFIED');
    inspector.setAttribute('digest', 'sha256:abc123');
    inspector.setAttribute('jcs-sha256', 'sha256:def456');
    inspector.setAttribute('signature-suite', 'Ed25519 + ML-DSA-65 / C2PA');
    inspector.setAttribute('receipt-json', '{"scenario":"demo","overallStatus":"PASS"}');
    host.appendChild(inspector);
    document.body.appendChild(host);

    try {
      const section = must(inspector.shadowRoot?.querySelector('section'));
      expect(section.getAttribute('data-mode')).toBe('readonly');
      expect(section.getAttribute('data-tau-state')).toBe('VERIFIED');
      expect(section.querySelector('[data-field="evidence-id"]')?.textContent).toBe(
        'preflight-ev-01',
      );
      expect(section.querySelector('[data-field="evidence-jcs-sha256"]')?.textContent).toBe(
        'sha256:def456',
      );
      expect(section.querySelector('[data-field="receipt-json"]')?.textContent).toContain(
        '"overallStatus": "PASS"',
      );

      const copyEvents: ArkheAgiEvidenceCopyDetail[] = [];
      inspector.addEventListener('arkhe-evidence-copy', (event) => {
        copyEvents.push((event as CustomEvent<ArkheAgiEvidenceCopyDetail>).detail);
      });

      const copyBtn = must(
        inspector.shadowRoot?.querySelector<HTMLButtonElement>('[data-action="copy-jcs-receipt"]'),
      );
      copyBtn.click();
      await Promise.resolve();
      await Promise.resolve();

      expect(writeText).toHaveBeenCalledWith('{"scenario":"demo","overallStatus":"PASS"}');
      expect(copyEvents).toEqual([
        {
          evidenceId: 'preflight-ev-01',
          jcsSha256: 'sha256:def456',
          receiptJson: '{"scenario":"demo","overallStatus":"PASS"}',
          copied: true,
        },
      ]);
      expect(
        inspector.shadowRoot?.querySelector('[role="status"][aria-live="polite"]')?.textContent,
      ).toContain('Recibo RFC 8785 JCS copiado');

      // JSON inválido degrada fail-closed sem lançar exceção
      inspector.setAttribute('receipt-json', '{invalido');
      expect(
        inspector.shadowRoot?.querySelector('[role="status"][aria-live="polite"]')?.textContent,
      ).toContain('Aviso fail-closed');

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);
    } finally {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: originalClipboard,
      });
      host.remove();
    }
  });

  it('renderiza arkhe-agi-top-bar e arkhe-agi-evidence-inspector sem usar ShadowRoot.innerHTML (Trusted Types)', () => {
    registerArkheElements();
    const originalDescriptor = Object.getOwnPropertyDescriptor(ShadowRoot.prototype, 'innerHTML');
    Object.defineProperty(ShadowRoot.prototype, 'innerHTML', {
      configurable: true,
      get() {
        return originalDescriptor?.get?.call(this) ?? '';
      },
      set() {
        throw new TypeError('ShadowRoot.innerHTML is forbidden under Trusted Types');
      },
    });

    const host = document.createElement('div');
    try {
      const bar = document.createElement('arkhe-agi-top-bar');
      bar.setAttribute('tau', 'HOLD');
      const inspector = document.createElement('arkhe-agi-evidence-inspector');
      inspector.setAttribute('receipt-json', '{"ok":true}');
      host.append(bar, inspector);
      document.body.appendChild(host);

      expect(bar.shadowRoot?.querySelector('section')?.getAttribute('data-tau-state')).toBe('HOLD');
      expect(inspector.shadowRoot?.querySelector('pre')?.textContent).toContain('"ok": true');
    } finally {
      host.remove();
      if (originalDescriptor) {
        Object.defineProperty(ShadowRoot.prototype, 'innerHTML', originalDescriptor);
      }
    }
  });
});

describe('Custom Elements AGI fail-closed (@arkhe/ui/elements)', () => {
  const VALID_SHA256 = 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
  const PLACEHOLDER_SHA256 = `sha256:${'0'.repeat(64)}`;

  it('registra arkhe-agi-top-bar, arkhe-agi-evidence-inspector e arkhe-agi-fail-closed-modal via registerArkheElements()', () => {
    registerArkheElements();
    for (const tag of ARKHE_AGI_ELEMENT_TAGS) {
      expect(customElements.get(tag)).toBeDefined();
    }
  });

  it('arkhe-agi-top-bar expõe tau, freeze-gate, bitllm-health, bloqueio fail-closed e tabular-nums', async () => {
    registerArkheElements();
    const host = document.createElement('div');
    document.body.appendChild(host);
    try {
      const topBar = document.createElement('arkhe-agi-top-bar') as ArkheAgiTopBarElement;
      topBar.setAttribute('tau', 'HOLD');
      topBar.setAttribute('freeze-gate', 'NOT_AUTHORIZED');
      topBar.setAttribute('bitllm-health', 'ONLINE');
      host.appendChild(topBar);

      expect(topBar.tauState).toBe('HOLD');
      expect(topBar.freezeGateStatus).toBe('NOT_AUTHORIZED');
      expect(topBar.bitllmHealth).toBe('ONLINE');
      expect(topBar.isAuthorityLocked).toBe(true);

      const shadow = must(topBar.shadowRoot);
      expect(shadow.querySelector('[data-testid="agi-top-bar-tau"]')?.textContent).toBe(
        'tau: HOLD',
      );
      expect(shadow.querySelector('[data-testid="agi-top-bar-freeze-gate"]')?.textContent).toBe(
        'Freeze Gate: NOT_AUTHORIZED',
      );
      expect(shadow.querySelector('[data-testid="agi-top-bar-bitllm"]')?.textContent).toBe(
        'BitLLM: ONLINE',
      );
      expect(shadow.querySelector('style')?.textContent).toContain('tabular-nums');
      expect(shadow.querySelector('style')?.textContent).toContain('prefers-reduced-motion');

      topBar.setAttribute('tau', 'VERIFIED');
      topBar.setAttribute('freeze-gate', 'AUTHORIZED');
      expect(topBar.isAuthorityLocked).toBe(false);

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);
    } finally {
      host.remove();
    }
  });

  it('arkhe-agi-evidence-inspector valida jcs-sha256, rejeita placeholder e emite arkhe-copy', async () => {
    registerArkheElements();
    const host = document.createElement('div');
    document.body.appendChild(host);
    try {
      const inspector = document.createElement(
        'arkhe-agi-evidence-inspector',
      ) as ArkheAgiEvidenceInspectorElement;
      inspector.setAttribute('payload-json', JSON.stringify({ schema: 'usf.v1', ok: true }));
      inspector.setAttribute('jcs-sha256', PLACEHOLDER_SHA256);
      inspector.setAttribute('pqc-status', 'HOLD');
      host.appendChild(inspector);

      expect(inspector.hasValidDigest).toBe(false);
      expect(
        must(inspector.shadowRoot).querySelector('[data-testid="agi-evidence-alert"]'),
      ).not.toBeNull();

      inspector.setAttribute('jcs-sha256', VALID_SHA256);
      inspector.setAttribute('pqc-status', 'VERIFIED');
      expect(inspector.hasValidDigest).toBe(true);
      expect(
        must(inspector.shadowRoot).querySelector('[data-testid="agi-evidence-alert"]'),
      ).toBeNull();

      const onCopy = vi.fn();
      inspector.addEventListener('arkhe-copy', (event) => {
        onCopy((event as CustomEvent).detail);
      });
      const copyBtn = must(
        must(inspector.shadowRoot).querySelector<HTMLButtonElement>(
          '[data-testid="agi-evidence-copy-btn"]',
        ),
      );
      copyBtn.click();
      expect(onCopy).toHaveBeenCalledTimes(1);
      expect(onCopy).toHaveBeenCalledWith(expect.objectContaining({ jcsSha256: VALID_SHA256 }));
      expect(
        must(inspector.shadowRoot).querySelector('[data-testid="agi-evidence-live"]')?.textContent,
      ).toContain('Recibo JCS');

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);
    } finally {
      host.remove();
    }
  });

  it('arkhe-agi-fail-closed-modal bloqueia arkhe-submit quando pré-condições falham e emite apenas quando todas passam', async () => {
    registerArkheElements();
    const host = document.createElement('div');
    document.body.appendChild(host);
    try {
      // 1. agi-dispatch-action
      const dispatchModal = document.createElement(
        'arkhe-agi-fail-closed-modal',
      ) as ArkheAgiFailClosedModalElement;
      dispatchModal.setAttribute('modal-kind', 'agi-dispatch-action');
      dispatchModal.setAttribute('open', 'true');
      dispatchModal.setAttribute('tau', 'HOLD');
      dispatchModal.setAttribute('freeze-gate', 'NOT_AUTHORIZED');
      host.appendChild(dispatchModal);

      const onSubmit = vi.fn();
      const onClose = vi.fn();
      dispatchModal.addEventListener('arkhe-submit', (event) => {
        onSubmit((event as CustomEvent<ArkheAgiSubmitDetail>).detail);
      });
      dispatchModal.addEventListener('arkhe-close', (event) => {
        onClose((event as CustomEvent).detail);
      });

      const submitBtnBlocked = must(
        must(dispatchModal.shadowRoot).querySelector<HTMLButtonElement>(
          '[data-testid="agi-modal-submit-btn"]',
        ),
      );
      submitBtnBlocked.click();
      expect(onSubmit).not.toHaveBeenCalled();
      expect(
        must(dispatchModal.shadowRoot)
          .querySelector('[data-testid="agi-modal-alert"]')
          ?.getAttribute('role'),
      ).toBe('alert');

      // Satisfaz todas as pré-condições fail-closed
      dispatchModal.setAttribute('tau', 'VERIFIED');
      dispatchModal.setAttribute('freeze-gate', 'AUTHORIZED');
      dispatchModal.setAttribute('action-scope', 'usf://agi/dispatch/safe-op');
      dispatchModal.setAttribute('consent-scope', 'lgpd:auditoria-local');
      dispatchModal.setAttribute('budget-cost', '10');
      dispatchModal.setAttribute('budget-remaining', '50');
      dispatchModal.setAttribute('pii-detected', 'false');
      dispatchModal.setAttribute('safety-veto', 'false');
      dispatchModal.setAttribute('gates-passed', 'G0,G1,G2,G3,G4,G5');

      const submitBtnAllowed = must(
        must(dispatchModal.shadowRoot).querySelector<HTMLButtonElement>(
          '[data-testid="agi-modal-submit-btn"]',
        ),
      );
      submitBtnAllowed.click();
      expect(onSubmit).toHaveBeenCalledTimes(1);
      expect(onSubmit).toHaveBeenCalledWith(
        expect.objectContaining({
          modalKind: 'agi-dispatch-action',
          verdict: 'ALLOWED',
        }),
      );

      // 2. agi-containment-control
      const containmentModal = document.createElement(
        'arkhe-agi-fail-closed-modal',
      ) as ArkheAgiFailClosedModalElement;
      containmentModal.setAttribute('modal-kind', 'agi-containment-control');
      containmentModal.setAttribute('open', 'true');
      containmentModal.setAttribute('target-id', 'node-alpha-01');
      containmentModal.setAttribute('reason', 'curto');
      containmentModal.setAttribute('explicit-confirmation', 'false');
      host.appendChild(containmentModal);

      const onContainmentSubmit = vi.fn();
      containmentModal.addEventListener('arkhe-submit', (event) => {
        onContainmentSubmit((event as CustomEvent<ArkheAgiSubmitDetail>).detail);
      });
      expect(containmentModal.attemptSubmit().allowed).toBe(false);
      expect(onContainmentSubmit).not.toHaveBeenCalled();

      containmentModal.setAttribute('reason', 'Quarentena imediata por divergência de prova PQC');
      containmentModal.setAttribute('explicit-confirmation', 'true');
      expect(containmentModal.attemptSubmit().allowed).toBe(true);
      expect(onContainmentSubmit).toHaveBeenCalledTimes(1);

      // 3. agi-model-promotion
      const promoModal = document.createElement(
        'arkhe-agi-fail-closed-modal',
      ) as ArkheAgiFailClosedModalElement;
      promoModal.setAttribute('modal-kind', 'agi-model-promotion');
      promoModal.setAttribute('open', 'true');
      promoModal.setAttribute('tau', 'VERIFIED');
      promoModal.setAttribute('freeze-gate', 'AUTHORIZED');
      promoModal.setAttribute('model-id', 'arkhe-bitllm-7b-v1');
      promoModal.setAttribute('registry-op', 'promote');
      promoModal.setAttribute('expressivity', 'Hybrid');
      promoModal.setAttribute('evidence-digest', PLACEHOLDER_SHA256);
      promoModal.setAttribute(
        'current-digest',
        'sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
      );
      promoModal.setAttribute(
        'candidate-digest',
        'sha256:f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba9876543210fedcba9876543210',
      );
      promoModal.setAttribute('o06-passed', '48');
      promoModal.setAttribute('o06-total', '48');
      promoModal.setAttribute('confirm-step', '2');
      promoModal.setAttribute('pending-gates', '0');
      host.appendChild(promoModal);

      const onPromoSubmit = vi.fn();
      promoModal.addEventListener('arkhe-submit', (event) => {
        onPromoSubmit((event as CustomEvent<ArkheAgiSubmitDetail>).detail);
      });
      expect(promoModal.attemptSubmit().allowed).toBe(false);
      expect(onPromoSubmit).not.toHaveBeenCalled();

      promoModal.setAttribute('evidence-digest', VALID_SHA256);
      expect(promoModal.attemptSubmit().allowed).toBe(true);
      expect(onPromoSubmit).toHaveBeenCalledTimes(1);

      const results = await axe.run(host);
      expect(results.violations).toEqual([]);

      // Escape fecha o modal e emite arkhe-close
      const dialogEl = must(must(dispatchModal.shadowRoot).querySelector('[role="dialog"]'));
      dialogEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      expect(onClose).toHaveBeenCalledWith({
        modalKind: 'agi-dispatch-action',
        reason: 'escape',
      });
    } finally {
      host.remove();
    }
  });
});
