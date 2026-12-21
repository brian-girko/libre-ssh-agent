# list-view (fork)

- Upstream: <https://github.com/lunu-bounir/list-view>
- Homepage: <https://webextension.org/custom-component/list-view/index.html>
- Upstream version: 0.2.1
- License: Mozilla Public License 2.0 (see `LICENSE`)

The destination key picker uses a modified fork in
`src/ui/data/select/key-list-view.ts`, registered as `<key-list-view>`.

Changes from upstream:

- Replaced the visually hidden native `<select multiple>` with a selectable
  ARIA listbox and keyed option rows.
- Added click selection with Ctrl/Cmd-click toggling, Shift-click range
  selection, and Ctrl/Cmd+Shift-click additive range selection.
- Added a keyed `setVisibleItems()` API so filtering and sorting remove,
  reinsert, and reorder existing rows without losing selection or focus.
- Added `setSelectedIds()` and `revealFirstSelected()` helpers; selections for
  rows hidden by a filter are retained inside the component.
- Added roving focus (one tab stop), arrow/Page/Home/End navigation that selects
  the focused row, Space toggling, and type-ahead navigation across key names.
- Added accessible names/descriptions for the name, key type, and fingerprint.
- Removed drag-to-reorder, the stock option/slot API, and the native select
  selection model in favor of the app-specific credential list behavior.

The modified source file retains an MPL-2.0 notice, and the build keeps legal
comments in the bundled output.
