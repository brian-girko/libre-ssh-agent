/*!
 * key-list-view - compact, checkbox-based credential list.
 * Original "list-view" custom component, Copyright (C) 2022 [Lunu Bounir].
 * Forked and modified for Libre SSH Agent from list-view v0.2.1.
 * Upstream: https://github.com/lunu-bounir/list-view
 * License: MPL-2.0 (https://www.mozilla.org/MPL/2.0/)
 *
 * Changes for Libre SSH Agent: replaces the hidden native select with real
 * checkbox rows, adds keyed visibility/reordering that preserves selection and
 * focus, and implements roving focus with type-ahead navigation. Drag reorder
 * is intentionally omitted because sort order is controlled by the picker.
 */

import { candidateTypeLabel, normalizeKeySearch } from '../../../shared/key-picker';
import type { SelectionCandidate } from '../../../shared/protocol';

export const KEY_LIST_SELECTION_EVENT = 'key-list-selection-change';

export interface KeyListSelectionDetail {
  selectedIds: string[];
}

interface KeyRow {
  id: string;
  item: SelectionCandidate;
  li: HTMLLIElement;
  checkbox: HTMLInputElement;
  name: HTMLSpanElement;
  type: HTMLSpanElement;
  fingerprint: HTMLSpanElement;
}

let nextInstanceId = 0;

function shadowElement<T extends Element>(root: ShadowRoot, selector: string): T {
  const element = root.querySelector<T>(selector);
  if (!element) throw new Error(`Missing key-list-view element ${selector}`);
  return element;
}

export class KeyListView extends HTMLElement {
  static get observedAttributes(): string[] {
    return ['group-label'];
  }

  #shadow: ShadowRoot;
  #viewport: HTMLDivElement;
  #list: HTMLUListElement;
  #rows = new Map<string, KeyRow>();
  #visibleIds: string[] = [];
  #selected = new Set<string>();
  #activeId: string | null = null;
  #idPrefix: string;
  #rowSequence = 0;
  #typeaheadBuffer = '';
  #typeaheadAt = 0;
  #typeaheadTimer: ReturnType<typeof setTimeout> | undefined;

  constructor() {
    super();
    this.#idPrefix = `key-list-${++nextInstanceId}`;
    this.#shadow = this.attachShadow({ mode: 'open' });
    this.#shadow.innerHTML = `
      <style>
        :host {
          display: flex;
          flex-direction: column;
          min-block-size: 0;
          color: var(--text);
          font: inherit;
        }
        *,
        *::before,
        *::after {
          box-sizing: border-box;
        }
        #viewport {
          display: block;
          flex: 1 1 auto;
          inline-size: 100%;
          min-block-size: 0;
          overflow-y: auto;
          overscroll-behavior: contain;
          scrollbar-gutter: stable;
          border: 1px solid var(--border);
          border-radius: 10px;
          background: var(--surface);
          scrollbar-width: thin;
          scrollbar-color: var(--text-muted) var(--surface-muted);
        }
        #header,
        .row-label {
          display: grid;
          grid-template-columns: 1.35rem minmax(0, 1.15fr) minmax(5.4rem, 0.62fr) minmax(0, 1.35fr);
          gap: 0.55rem;
          align-items: center;
        }
        #header {
          position: sticky;
          inset-block-start: 0;
          z-index: 2;
          flex: none;
          padding: 0.45rem 0.65rem;
          border-block-end: 1px solid var(--border);
          background: var(--surface-muted);
          color: var(--text-muted);
          font-size: 0.76rem;
          font-weight: 700;
          letter-spacing: 0.01em;
        }
        #header > span {
          min-inline-size: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }
        #list {
          margin: 0;
          padding: 0;
          list-style: none;
        }
        .row {
          border-block-start: 1px solid var(--border);
        }
        .row:first-child {
          border-block-start: 0;
        }
        .row-label {
          min-block-size: 40px;
          padding: 0.42rem 0.65rem;
          cursor: pointer;
        }
        .row-label:hover {
          background: var(--surface-muted);
        }
        .row:has(input:checked) .row-label {
          background: var(--accent-soft);
        }
        .row-label:has(input:focus-visible) {
          outline: 2px solid var(--focus);
          outline-offset: -2px;
          border-radius: 8px;
        }
        input[type="checkbox"] {
          inline-size: 1.05rem;
          block-size: 1.05rem;
          margin: 0;
          accent-color: var(--accent);
          cursor: pointer;
        }
        input[type="checkbox"]:focus-visible {
          outline: none;
        }
        .cell {
          min-inline-size: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }
        .name {
          font-weight: 700;
        }
        .type {
          color: var(--text-muted);
          font-size: 0.82rem;
        }
        .fingerprint {
          color: var(--text-muted);
          font-family: var(--mono);
          font-size: 0.72rem;
        }
        @media (max-width: 400px) {
          #header,
          .row-label {
            grid-template-columns: 1.35rem minmax(0, 1fr) auto;
            grid-template-areas:
              "check name type"
              "check fingerprint fingerprint";
            gap: 0.05rem 0.5rem;
          }
          #header {
            grid-template-areas: "check name type";
          }
          #header .header-fingerprint {
            display: none;
          }
          .row-label {
            padding-block: 0.4rem;
          }
          input[type="checkbox"],
          .header-check {
            grid-area: check;
          }
          .name,
          .header-name {
            grid-area: name;
          }
          .type,
          .header-type {
            grid-area: type;
          }
          .fingerprint {
            grid-area: fingerprint;
          }
        }
      </style>
      <div id="viewport" role="group" part="viewport">
        <div id="header" part="header" aria-hidden="true">
          <span class="header-check" part="header-check"></span>
          <span class="header-name" part="header-name">Name</span>
          <span class="header-type" part="header-type">Type</span>
          <span class="header-fingerprint" part="header-fingerprint">Fingerprint</span>
        </div>
        <ul id="list" part="list"></ul>
      </div>
    `;
    this.#viewport = shadowElement<HTMLDivElement>(this.#shadow, '#viewport');
    this.#list = shadowElement<HTMLUListElement>(this.#shadow, '#list');
    this.#syncGroupLabel();

    this.#list.addEventListener('focusin', (event) => this.#onFocusIn(event));
    this.#list.addEventListener('keydown', (event) => this.#onKeyDown(event));
  }

  connectedCallback(): void {
    this.#syncGroupLabel();
  }

  attributeChangedCallback(name: string): void {
    if (name === 'group-label') this.#syncGroupLabel();
  }

  get selectedIds(): string[] {
    return [...this.#selected];
  }

  setSelectedIds(ids: Iterable<string>): void {
    this.#selected = new Set(ids);
    for (const row of this.#rows.values()) this.#syncChecked(row);
    if (!this.#activeId || !this.#rows.has(this.#activeId)) this.#ensureActive();
    this.#updateTabStops();
  }

  setVisibleItems(items: readonly SelectionCandidate[]): void {
    const visibleIds = new Set(items.map((item) => item.id));
    const focusWasInside = this.#shadow.activeElement !== null;

    for (const [id, row] of [...this.#rows]) {
      if (!visibleIds.has(id)) {
        row.li.remove();
        this.#rows.delete(id);
      }
    }

    for (const item of items) {
      const row = this.#ensureRow(item);
      this.#moveToEnd(row.li);
    }

    this.#visibleIds = items.map((item) => item.id);
    if (!this.#activeId || !visibleIds.has(this.#activeId)) {
      this.#activeId = this.#firstSelectedVisible() ?? this.#visibleIds[0] ?? null;
    }
    this.#updateTabStops();

    // If the focused row was filtered out, keep keyboard focus inside the
    // list instead of dropping it on the page body. Filtering from the search
    // input leaves focus there, so this only helps programmatic updates.
    if (focusWasInside && !this.#shadow.activeElement && this.#activeId) {
      this.#rows.get(this.#activeId)?.checkbox.focus({ preventScroll: true });
    }
  }

  revealFirstSelected(): void {
    const id = this.#firstSelectedVisible();
    if (!id) return;
    this.#rows.get(id)?.li.scrollIntoView({ block: 'center', inline: 'nearest' });
  }

  override focus(options?: FocusOptions): void {
    const id = this.#activeId ?? this.#firstSelectedVisible() ?? this.#visibleIds[0];
    if (id) this.#rows.get(id)?.checkbox.focus(options);
    else super.focus(options);
  }

  #syncGroupLabel(): void {
    const label = this.getAttribute('group-label')?.trim();
    this.#viewport.setAttribute('aria-label', label || 'Keys');
  }

  #moveToEnd(node: HTMLLIElement): void {
    const list = this.#list as HTMLUListElement & {
      moveBefore?: (node: Node, child: Node | null) => void;
    };
    // moveBefore() throws HierarchyRequestError when a detached node is moved
    // into a connected parent. New rows are inserted normally; only rows
    // already parented in this list use the state-preserving move path.
    if (node.parentNode !== list) {
      list.append(node);
      return;
    }
    if (node === list.lastElementChild) return;
    if (typeof list.moveBefore === 'function') {
      try {
        list.moveBefore(node, null);
      } catch {
        // Fall back to a normal move if the engine rejects the operation.
        list.append(node);
      }
    } else {
      list.append(node);
    }
  }

  #ensureRow(item: SelectionCandidate): KeyRow {
    const existing = this.#rows.get(item.id);
    if (existing) {
      if (existing.item !== item) {
        existing.item = item;
        this.#updateRowText(existing);
      }
      this.#syncChecked(existing);
      return existing;
    }

    const li = document.createElement('li');
    li.className = 'row';
    li.setAttribute('part', 'row');
    li.dataset.keyId = item.id;

    const label = document.createElement('label');
    label.className = 'row-label';
    label.setAttribute('part', 'row-label');

    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.dataset.keyId = item.id;
    checkbox.tabIndex = -1;
    checkbox.setAttribute('part', 'checkbox');

    const sequence = ++this.#rowSequence;
    const nameId = `${this.#idPrefix}-name-${sequence}`;
    const typeId = `${this.#idPrefix}-type-${sequence}`;
    const fingerprintId = `${this.#idPrefix}-fingerprint-${sequence}`;

    const name = document.createElement('span');
    name.className = 'cell name';
    name.id = nameId;
    name.setAttribute('part', 'name');

    const type = document.createElement('span');
    type.className = 'cell type';
    type.id = typeId;
    type.setAttribute('part', 'type');

    const fingerprint = document.createElement('span');
    fingerprint.className = 'cell fingerprint';
    fingerprint.id = fingerprintId;
    fingerprint.setAttribute('part', 'fingerprint');

    checkbox.setAttribute('aria-labelledby', `${nameId} ${typeId}`);
    checkbox.setAttribute('aria-describedby', fingerprintId);

    const id = item.id;
    checkbox.addEventListener('change', () => this.#onToggle(id, checkbox));

    label.append(checkbox, name, type, fingerprint);
    li.append(label);

    const row: KeyRow = { id, item, li, checkbox, name, type, fingerprint };
    this.#rows.set(id, row);
    this.#updateRowText(row);
    this.#syncChecked(row);
    return row;
  }

  #updateRowText(row: KeyRow): void {
    row.name.textContent = row.item.name;
    row.name.title = row.item.name;
    const typeLabel = candidateTypeLabel(row.item);
    row.type.textContent = typeLabel;
    row.type.title = typeLabel;
    row.fingerprint.textContent = row.item.fingerprint;
    row.fingerprint.title = row.item.fingerprint;
  }

  #syncChecked(row: KeyRow): void {
    row.checkbox.checked = this.#selected.has(row.id);
  }

  #onToggle(id: string, checkbox: HTMLInputElement): void {
    if (checkbox.checked) this.#selected.add(id);
    else this.#selected.delete(id);
    const detail: KeyListSelectionDetail = { selectedIds: this.selectedIds };
    this.dispatchEvent(new CustomEvent<KeyListSelectionDetail>(KEY_LIST_SELECTION_EVENT, {
      detail,
      bubbles: true,
    }));
  }

  #firstSelectedVisible(): string | null {
    for (const id of this.#visibleIds) {
      if (this.#selected.has(id) && this.#rows.has(id)) return id;
    }
    return null;
  }

  #ensureActive(): void {
    if (this.#activeId && this.#rows.has(this.#activeId)) return;
    this.#activeId = this.#firstSelectedVisible() ??
      this.#visibleIds.find((id) => this.#rows.has(id)) ??
      null;
  }

  #updateTabStops(): void {
    for (const [id, row] of this.#rows) {
      row.checkbox.tabIndex = id === this.#activeId ? 0 : -1;
    }
  }

  #activate(id: string, moveFocus: boolean): void {
    const row = this.#rows.get(id);
    if (!row) return;
    this.#activeId = id;
    this.#updateTabStops();
    if (moveFocus) {
      row.checkbox.focus({ preventScroll: true });
      row.li.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }

  #onFocusIn(event: FocusEvent): void {
    const target = event.target;
    if (!(target instanceof HTMLInputElement) || target.type !== 'checkbox') return;
    const id = target.dataset.keyId;
    if (!id || !this.#rows.has(id) || this.#activeId === id) return;
    this.#activeId = id;
    this.#updateTabStops();
  }

  #onKeyDown(event: KeyboardEvent): void {
    const target = event.target;
    if (!(target instanceof HTMLInputElement) || target.type !== 'checkbox') return;
    if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return;

    const currentId = target.dataset.keyId ?? null;
    const currentIndex = currentId ? this.#visibleIds.indexOf(currentId) : -1;
    let nextIndex: number | null = null;

    switch (event.key) {
      case 'ArrowDown':
        nextIndex = currentIndex < 0 ? 0 : Math.min(currentIndex + 1, this.#visibleIds.length - 1);
        break;
      case 'ArrowUp':
        nextIndex = currentIndex < 0
          ? this.#visibleIds.length - 1
          : Math.max(currentIndex - 1, 0);
        break;
      case 'PageDown':
        nextIndex = Math.min(currentIndex + 8, this.#visibleIds.length - 1);
        break;
      case 'PageUp':
        nextIndex = Math.max(currentIndex - 8, 0);
        break;
      case 'Home':
        nextIndex = 0;
        break;
      case 'End':
        nextIndex = this.#visibleIds.length - 1;
        break;
      case 'Enter':
        event.preventDefault();
        target.click();
        return;
      default:
        if (event.key.length === 1 && event.key !== ' ') {
          if (this.#handleTypeahead(event.key)) event.preventDefault();
        }
        return;
    }

    if (nextIndex === null || this.#visibleIds.length === 0) return;
    event.preventDefault();
    const clamped = Math.max(0, Math.min(nextIndex, this.#visibleIds.length - 1));
    this.#activate(this.#visibleIds[clamped], true);
  }

  #handleTypeahead(char: string): boolean {
    const normalized = normalizeKeySearch(char);
    if (!normalized) return false;

    const now = Date.now();
    if (now - this.#typeaheadAt > 700) this.#typeaheadBuffer = '';
    this.#typeaheadAt = now;

    let buffer = this.#typeaheadBuffer + normalized;
    // Repeating the same letter cycles through matches, matching list-view's
    // "press a letter repeatedly" behavior.
    if (buffer.length > 1 && [...buffer].every((value) => value === buffer[0])) {
      buffer = buffer[0];
    }
    this.#typeaheadBuffer = buffer;

    if (this.#typeaheadTimer !== undefined) clearTimeout(this.#typeaheadTimer);
    this.#typeaheadTimer = setTimeout(() => {
      this.#typeaheadBuffer = '';
      this.#typeaheadTimer = undefined;
    }, 700);

    if (this.#visibleIds.length === 0) return false;
    const currentIndex = this.#activeId ? this.#visibleIds.indexOf(this.#activeId) : -1;
    const start = currentIndex >= 0
      ? currentIndex + (buffer.length === 1 ? 1 : 0)
      : 0;

    for (let offset = 0; offset < this.#visibleIds.length; offset += 1) {
      const index = (start + offset) % this.#visibleIds.length;
      const id = this.#visibleIds[index];
      const row = this.#rows.get(id);
      if (row && normalizeKeySearch(row.item.name).startsWith(buffer)) {
        this.#activate(id, true);
        return true;
      }
    }
    return false;
  }
}

if (!customElements.get('key-list-view')) {
  customElements.define('key-list-view', KeyListView);
}
