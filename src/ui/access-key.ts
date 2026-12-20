// Renders a button's access-key mnemonic as an underlined character and keeps
// the native accesskey attribute in sync with the label.
export function setAccessKeyLabel(button: HTMLButtonElement, label: string, key: string): void {
  button.accessKey = key;
  const wrapper = document.createElement('span');
  wrapper.className = 'access-key-label';
  const index = label.toLowerCase().indexOf(key.toLowerCase());
  if (index < 0) {
    wrapper.textContent = label;
    button.replaceChildren(wrapper);
    return;
  }
  const mark = document.createElement('span');
  mark.className = 'access-key';
  mark.textContent = label[index];
  wrapper.append(label.slice(0, index), mark, label.slice(index + 1));
  button.replaceChildren(wrapper);
}
