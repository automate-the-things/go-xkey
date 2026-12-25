import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import DataTable from './DataTable.svelte';

afterEach(() => cleanup());

function renderTable() {
  const select = vi.fn();
  const rowclick = vi.fn();
  const rowdblclick = vi.fn();
  const view = render(DataTable, {
    props: {
      columns: [{ key: 'name', label: 'Name' }],
      rows: [
        { id: 'a', name: 'Alpha' },
        { id: 'b', name: 'Beta' },
      ],
      selectable: true,
    },
    events: { select, rowclick, rowdblclick },
  });
  // The first checkbox is the one in the header.
  const checkbox = view.getAllByRole('checkbox')[1] as HTMLInputElement;
  const row = view.getByText('Alpha').closest('tr') as HTMLElement;
  return { view, select, rowclick, rowdblclick, checkbox, row };
}

function selection(select: ReturnType<typeof vi.fn>, call: number): string[] {
  return [...select.mock.calls[call][0].detail.selectedIds];
}

describe('DataTable selection', () => {
  it('changes the selection once for a click on the checkbox', async () => {
    const { select, rowclick, checkbox, row } = renderTable();

    await fireEvent.click(checkbox);
    expect(select).toHaveBeenCalledTimes(1);
    expect(selection(select, 0)).toEqual(['a']);
    expect(checkbox).toBeChecked();
    expect(row).toHaveClass('selected');

    await fireEvent.click(checkbox);
    expect(select).toHaveBeenCalledTimes(2);
    expect(selection(select, 1)).toEqual([]);
    expect(checkbox).not.toBeChecked();
    expect(row).not.toHaveClass('selected');

    expect(rowclick).not.toHaveBeenCalled();
  });

  it('changes the selection once for a space on the checkbox', async () => {
    const { select, rowclick, checkbox, row } = renderTable();

    checkbox.focus();
    await userEvent.keyboard(' ');

    expect(select).toHaveBeenCalledTimes(1);
    expect(selection(select, 0)).toEqual(['a']);
    expect(checkbox).toBeChecked();
    expect(row).toHaveClass('selected');
    expect(rowclick).not.toHaveBeenCalled();
  });

  it('selects the row and sends rowclick for a click on the row', async () => {
    const { view, select, rowclick, checkbox, row } = renderTable();

    await fireEvent.click(view.getByText('Alpha'));

    expect(select).toHaveBeenCalledTimes(1);
    expect(selection(select, 0)).toEqual(['a']);
    expect(checkbox).toBeChecked();
    expect(row).toHaveClass('selected');
    expect(rowclick).toHaveBeenCalledTimes(1);
    expect(rowclick.mock.calls[0][0].detail.row).toEqual({ id: 'a', name: 'Alpha' });
  });

  it('sends no rowdblclick for a double click on the checkbox', async () => {
    const { rowdblclick, checkbox } = renderTable();

    await fireEvent.dblClick(checkbox);

    expect(rowdblclick).not.toHaveBeenCalled();
  });

  it('sends rowdblclick once for a double click on the row', async () => {
    const { view, rowdblclick } = renderTable();

    await fireEvent.dblClick(view.getByText('Alpha'));

    expect(rowdblclick).toHaveBeenCalledTimes(1);
    expect(rowdblclick.mock.calls[0][0].detail.row).toEqual({ id: 'a', name: 'Alpha' });
  });
});
