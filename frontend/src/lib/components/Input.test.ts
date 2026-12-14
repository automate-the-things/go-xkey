import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import Input from './Input.svelte';

/**
 * An invalid field keeps its error ring while it has focus: the focus rule
 * must not paint the ordinary primary ring over the error state. The
 * assertion reads the computed style the browser engine resolves from the
 * component's own stylesheet, so removing or weakening the
 * `.input-error.input-focused` rule fails it.
 */

afterEach(() => {
  cleanup();
});

describe('Input focus ring', () => {
  it('draws the error ring on a focused field with a validation error', async () => {
    const view = render(Input, { props: { label: 'Region', error: 'Region is required' } });
    const field = view.getByLabelText('Region');

    await fireEvent.focus(field);

    expect(getComputedStyle(field).boxShadow).toBe('0 0 0 1px var(--color-error)');
  });

  it('draws the primary ring on a focused valid field', async () => {
    const view = render(Input, { props: { label: 'Region' } });
    const field = view.getByLabelText('Region');

    await fireEvent.focus(field);

    expect(getComputedStyle(field).boxShadow).toBe('0 0 0 1px var(--color-primary)');
  });
});
