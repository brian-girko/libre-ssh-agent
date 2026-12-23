# Libre SSH Agent

A Manifest V3 Chrome extension that acts as an SSH agent for Linux and macOS. It
keeps Ed25519, ECDSA P-384, and RSA private keys encrypted in
`chrome.storage.local` under a master password, asks which keys each SSH
destination may see, and normally asks you to approve each signature an
application requests. An explicit **Send selected keys** picker choice
authorizes signing with those keys for that connection, and an active timed or
session destination selection authorizes its keys for that destination, both
without the confirmation window.

There is **no helper binary, child process, or daemon**. The entire SSH agent
server runs inside the stock
[`andy-portmen/native-client`](https://github.com/andy-portmen/native-client)
`com.add0n.node` host, using that host's existing `script` / `post-message`
session. The only native component is native-client itself.

```
ssh / git / IDE
      │  SSH agent protocol
      ▼
stock native-client host process (com.add0n.node)
  - runs native/agent-server.js in its script VM session
  - owns a per-profile generated socket path (default /tmp/libre-ssh-agent-<random>/agent.sock, mode 0600, dir 0700)
  - speaks the SSH agent wire protocol in-process
      │  JSON messages via native-client push() / post-message
      ▼
extension service worker
  - per-key private-key encryption, WebCrypto signing, approval queue, destination selections, key decryption cache
      ├── side panel (data/sidepanel/sidepanel.html)
      └── confirmation window (data/confirm/confirm.html)
```

The extension sends the agent source to the stock native-client host with its
`script` command. That script requires only Node built-ins
(`net`, `fs`, `path`, `buffer`, `process`, `crypto`, `timers`) and is given no
other host access. There is no extra binary to download, sign, or install.

## What it does

- Generates Ed25519, ECDSA P-384 (`ecdsa-sha2-nistp384`), and RSA 3072/4096
  keys. A generated key can optionally have its own key password. If set, the
  private key is serialized as an encrypted OpenSSH key (bcrypt KDF +
  AES-256-CTR) and that ciphertext is sealed under the master-password key, the
  key password is never stored, and the key card shows a **Password** badge. The
  key password is requested in the signing confirmation dialog each time that
  key signs and is discarded after the signature. Leaving it blank creates a
  normal key protected by the master password alone.
- Imports OpenSSH private keys (`openssh-key-v1`), from a file or pasted into
  the import text box, unencrypted or passphrase-protected (bcrypt KDF with
  `aes128-ctr`, `aes192-ctr`, or `aes256-ctr`). Encrypted keys are stored as-is
  without asking for their passphrase during import; the original passphrase is
  never stored and is requested in the signing confirmation dialog each time
  the key is used. Unencrypted imported keys are sealed as JWK private material
  under the master password. Supports Ed25519, ECDSA P-384
  (`ecdsa-sha2-nistp384`), and RSA keys. RSA keys must be 2048 bits or larger.
- Key cards have one **Copy key** button: click to copy the public key, or
  Shift+click to copy the private key. Private-key copying requires re-entering
  the master password in the side panel, then confirming a second click to write
  the clipboard. Unprotected keys are copied as
  unencrypted OpenSSH private keys; keys with a key password (generated,
  imported encrypted, or upgraded legacy wrapped keys) are copied as encrypted
  OpenSSH private keys and still require that password to use. The prepared
  OpenSSH text is held in worker memory under a one-time ticket for at most 60
  seconds, cleared on use, cancel, key rename/delete, or vault lock, and is never
  persisted. Clipboard contents are shared with other applications and
  extensions and are not cleared automatically.
- The Settings page has **Export backup** and **Import backup** buttons for an
  encrypted full backup (`libre-ssh-agent-backup-YYYY-MM-DD.json`). Exporting
  re-enters the current master password and encrypts a snapshot of the vault
  record (sealed keys, destination mappings, and agent settings), the
  KeePassHelper ID, and the auto-lock setting with a fresh Argon2id salt and
  AES-256-GCM. The envelope exposes only format/version metadata, KDF
  parameters, and the ciphertext. Importing decrypts and validates the file,
  cancels any active session/approvals, and replaces all local extension data in
  one write; the restored vault stays locked and uses the master password that
  applied when the backup was created. Older vault formats must be upgraded by
  unlocking once before they can be exported.
- Stores a key record in `chrome.storage.local` (never sync). The master password
  is stretched with Argon2id (64 MiB, 3 iterations by default) into an AES-256-GCM
  key and a password-check value. **Each private key has its own AES-256-GCM
  ciphertext** with a unique IV and authenticated data binding it to its key
  record. Key names, public keys, fingerprints, destination mappings, and agent
  settings are plaintext metadata so they remain usable without unlocking key
  material. Records from older versions are upgraded to this format the next
  time they are unlocked. The master password must be at least 8 characters.
- The locked screen can change the master password after confirming the current
  one. The vault stays locked while every private key is re-encrypted under a
  fresh master key and salt; the old password stops working, and existing SSH
  key passwords are unchanged.
- Lists unlocked public keys to SSH clients and restricts them per destination
  using the `session-bind@openssh.com` host binding (see below). Key selection
  and key decryption are independent: choosing keys for a destination never
  asks for a password or decrypts a key.
- A signing request authorized by an explicit **Send selected keys** picker
  choice for that connection, or covered by an active timed or session
  destination selection, signs immediately when the key is usable: an
  unprotected key, or a password-protected key that is currently decrypted.
  Every other signing request opens a dedicated confirmation window showing the key name,
  fingerprint, signature algorithm, and (when OpenSSH reports it) the
  destination host key. For an unprotected key or an already-decrypted key, the
  window offers **Allow once** and **Reject**. For a password-protected key
  that is not yet decrypted, it also asks for the key password and offers
  **Decrypt once**, **For session**, and **Timed: Nm** (for example **Timed:
  15m**). A missing or wrong password keeps the request pending for retry.
  Decrypting for a timer or session keeps only the decrypted signing key in
  worker memory for that lifetime; future signatures still open the
  confirmation window (without the password field) unless the connection is
  picker-authorized or an active destination selection covers the key.
  Passwords are never stored.
- The destination picker offers **Send selected keys** (this connection only),
  **Send for session**, and **Send timed: N minutes**. **Send selected keys**
  authorizes those keys on that connection only, until the connection closes,
  the vault locks, or a new prompt replaces the choice; nothing is stored.
  Timed and session choices are stored per destination, and while active they
  let future connections to that destination skip the picker and allow the
  selected keys to sign without the confirmation window (password-protected
  keys still ask for their password when they are not decrypted).
- Approval and decryption choices in the confirmation window:
  - **Reject** — rejects the request; Esc also rejects.
  - **Allow once** — the blue primary action, focused when the prompt opens and
    activated by Enter. For a protected key not yet decrypted this is shown as
    **Decrypt once** and forgets the decrypted key after signing.
  - **For session** — asks for the password, signs once, and keeps the
    decrypted key in worker memory until you lock the vault, choose **Forget
    all** in the side panel, or restart Chrome. Not offered for unprotected or
    already-decrypted keys.
  - **Timed: Nm** — asks for the password, signs once, and keeps the
    decrypted key for the configured **Timed key decryption duration** (5
    minutes, 15 minutes, 1 hour, or 4 hours in Settings). The button shows the
    selected period in short form (5m, 15m, 1h, or 4h). Expiry is enforced
    against a monotonic deadline, so changing the system clock does not extend
    it.
  - For a password-protected key, the prompt starts with focus in the key
    password field. Forward Tab moves to the KeePassHelper fill button when
    available, then the action buttons.
- The side panel lists currently decrypted keys with their remaining time;
  **Forget all** clears them. Right-click the extension's toolbar action and
  choose **Forget passwords and decrypted keys** to clear them and their
  decryption timers from anywhere. Choose **Forget all key selections** to clear
  active timed/session destination selections, per-connection picker
  authorizations, and remembered last-choice defaults. The two actions are
  independent.
- Denies on timeout (60 seconds), window close, client disconnect, vault lock,
  worker restart, or native-host disconnect. Closing the window with requests
  queued denies all of them.
- While locked, private key material is cleared from worker memory but the
  agent socket remains available. An identity or signing request arriving while
  a vault exists opens one unlock popup and waits while you unlock. After a
  successful unlock, the waiting request continues automatically to the normal
  destination picker or signing confirmation; unlocking never approves a
  request by itself. Waiting consumes the request's normal 60-second signing or
  120-second identity-request lifetime, so a slow unlock may require a retry.
  Multiple requests share the popup. Closing the popup refuses its waiting
  requests; closing it does not open it again in a loop, though a later new
  request can. Requests arriving when no vault exists still receive no keys.
  Active destination selections are cleared by locking; agent settings remain
  visible and editable on the Settings page while locked.
- Optionally reads the vault master password and password-protected key
  passwords from the
  [KeePassHelper](https://webextension.org/listing/keepass-helper.html) browser
  extension when it is installed. See below.
- Stays unlocked until you click **Lock**, close Chrome, or the worker/native
  host restarts. Optional **Auto-lock after 15 minutes without signing
  activity** can be enabled in Settings (off by default). Locking the operating
  system does not lock the vault.

The agent socket accepts `SSH_AGENTC_REQUEST_IDENTITIES` (11),
`SSH_AGENTC_SIGN_REQUEST` (13), and the `SSH_AGENTC_EXTENSION` (27) commands
`session-bind@openssh.com` and `query` (which advertises only `session-bind`).
Key-management and other extension messages receive `SSH_AGENT_FAILURE`. Keys
can only be added or removed in the side panel. ECDSA signing uses
`ecdsa-sha2-nistp384` with SHA-384. RSA signing supports `rsa-sha2-256` and
`rsa-sha2-512` only; legacy SHA-1 `ssh-rsa` is refused.

## The application-identity limitation

The SSH agent protocol does not identify the requesting app, and Node's standard
library inside native-client cannot read kernel peer credentials (`SO_PEERCRED`
or equivalent). Therefore, with no helper component:

- The confirmation window cannot show which executable or terminal is asking.
  It shows the key, fingerprint, signature type, and a reminder to approve only
  an action you started.
- A decrypted key is necessarily scoped to the key, not to an app. Until its
  timer ends or you lock/forget/restart, any process running as your OS user can
  use it; the password is not asked again while the key stays decrypted.
  Signatures still open the confirmation window unless the connection was
  authorized from the picker or an active destination selection covers the key,
  in which case they sign without a window. The side panel lists decrypted
  keys with their remaining time and can forget them.

Socket permissions still stop other OS users from connecting, but they cannot
distinguish among processes running as you. If you need per-executable approval,
that requires a native component that can query the OS, which this version
deliberately does not include.

## Destination-aware key selection

OpenSSH 8.2+ clients send `session-bind@openssh.com` over the agent connection
immediately before asking for identities. It carries the server's host public
key, the initial key-exchange hash (session id), the server's KEX signature, and
whether the connection is forwarded. The native agent records that binding per
socket and passes it to the service worker with the identity list and every
sign request. The worker verifies the KEX signature with WebCrypto (Ed25519,
RSA SHA-2, ECDSA P-256/P-384/P-521) before trusting it.

The destination is identified by the **host key fingerprint**, never by a
hostname. A verified destination with no saved label is shown as **Verified
destination (unnamed)**; only clients without a verified host key are called
unidentified. One host key can be shared by different remote accounts such as
`root@example.com` and `user@example.com`; a per-destination selection therefore
applies to every account on that server.

Key selection and key decryption are separate:

- **Key selection** chooses which keys a connection or destination may use and
  for how long. **Send selected keys** authorizes its chosen keys for that
  connection; an active timed or session selection authorizes its keys across
  connections, both without a confirmation window once the key is usable.
- **Key decryption** only happens later, inside the signing confirmation window.
  Deciding which keys to offer never asks for a key password and never decrypts
  a key.

When an identity list is requested:

- **Verified destination with an active timed or session selection.** Its
  selected keys are advertised without opening the picker, and those keys sign
  without a confirmation window when they are unprotected or already decrypted.
  Timed selections expire after the configured **Timed destination selection
  duration**; session selections last until you lock the vault, remove the
  selection in **Settings → Destination selections**, or Chrome/extension
  restarts. Locking clears all selections.
- **Verified destination without an active selection.** The picker lists every
  unlocked key, with the keys you last sent to that destination pre-selected
  when they are still available. Choose one or many keys, then choose how long
  the selection applies. Choosing nothing and pressing **Deny**, closing the
  window, or letting the 2-minute timeout expire offers no keys and leaves the
  remembered keys unchanged.
- **Forwarded connection.** These are controlled by a server at the far end of
  an SSH chain, so they receive no keys unless **Allow forwarded agent
  connections** is enabled on the Settings page. If enabled, they go through the
  same picker and selection rules.
- **Unbound connection.** `ssh-add`, non-OpenSSH clients, clients without
  session-bind, and connections whose KEX signature fails verification have no
  trusted destination. With the default **Clients with no destination** setting
  (**Ask me which keys to offer**), the picker lists every unlocked key with
  nothing selected, hides the destination details, and warns that any local
  process using the agent socket can appear this way. Choosing keys restricts
  and authorizes signing on that connection the same way as a verified
  destination but is always connection-only. Setting **Clients with no destination** to **Offer all keys
  without asking** advertises every unlocked key with no picker (signatures
  still require confirmation), and **Offer no keys** disables the picker and
  answers such clients with no keys. Older vaults that stored `all` for the
  previous "ask" behavior load as **Ask me which keys to offer**. These
  destination settings live on the extension's **Settings** page, opened from
  the **Settings** button in the side panel header or from Chrome's extension
  details page.

The destination picker offers three ways to proceed with the selected keys:

- **Send selected keys** (blue primary action, Enter) sends the keys for this
  connection only and authorizes signatures with them until the connection
  closes, the vault locks, or a new prompt replaces the choice. Nothing is
  stored.
- **Send for session** stores the selected keys for this destination until you
  lock the vault, remove the selection, or restart Chrome. Future connections
  to that destination skip the picker and advertise those keys, and those keys
  sign without a confirmation window. Protected keys still ask for their
  password when they are not decrypted.
- **Send timed: N minutes** stores the selected keys for this destination for
  the configured **Timed destination selection duration**. While active, the
  selected keys sign without a confirmation window. When the timer expires, the
  next connection opens the picker again and signatures ask for confirmation
  again.

Session and timed selections require a verified destination; they are not
available to unidentified clients. Every account on the server shares the host
key and receives the selected keys. Protected keys are selected without asking
for their password; the password is requested the first time the key is used
for a signature, and after it is decrypted its signatures join the active
destination selection.

The last non-empty keys sent to a verified destination are remembered by host
key fingerprint in `chrome.storage.local`, so the next picker for that
destination opens with them pre-selected even after a session or timed
selection expires, the vault locks, or the browser restarts. Keys deleted in
the meantime are ignored. Remembering is only a starting selection: it never
advertises keys or approves a signature without a send action. Unidentified
clients have no destination, so their picker always starts with nothing
selected.

The destination picker shows keys as selectable rows without checkboxes. Click
a key to select only it; Ctrl-click or Cmd-click toggles keys, Shift-click
selects the visible range from the last anchor, and Ctrl+Shift-click or
Cmd+Shift-click adds that range. Use **Filter keys** to narrow by
name, key type, or fingerprint; multiple words must all match, and case and
accents are ignored. The **Sort** menu offers Name A–Z, Name Z–A, Newest first,
Oldest first, and Key type. The chosen sort is saved in
`chrome.storage.local` for this browser profile and restored the next time the
picker opens; the filter is not saved. Selections survive filtering and
sorting, and the summary warns when selected keys are hidden by the filter.
Space toggles the focused key, and pressing Enter on a key row or in
**Filter keys** sends the selected keys once. Arrow keys, Home/End, and typing a
key's name move focus and select the focused key; Ctrl/Cmd-arrow moves focus
without changing the selection, and Shift-arrow extends the selection. Opening
the picker focuses and selects the first selected key, or the first key when
none is selected, so Enter sends a key immediately. Press Ctrl+F or Cmd+F
anywhere in the picker to focus **Filter keys** and select any existing query.
In the key picker and signing confirmation, Enter runs the blue primary action
and Esc denies or rejects. Secondary buttons throughout the interfaces
underline their access-key character; use the browser's access-key gesture to
activate them. The picker's compact list is a modified fork of
[`list-view`](https://github.com/lunu-bounir/list-view) v0.2.1 under MPL-2.0;
see `third_party/list-view/UPSTREAM.md` and `LICENSE`.

The selection is cached per socket and is also enforced in the service worker
when a signature is requested: the SSH agent protocol treats the identity list
as advisory, so a client could ask to sign without listing first. A sign request
is refused (`not-selected`) when the key is not in the connection's selection,
an unbound connection has not completed a picker selection for that socket
while the policy is **Ask**, or the destination is forwarded and forwarding is
disabled; unbound clients are refused with `unbound-denied` when the policy is
**Offer no keys**, and **Offer all keys** allows any vault key subject to the
normal signature confirmation. Quiet listings for active destination selections
seed the connection selection with the selected keys.
Locking the vault clears the per-connection selections, destination selections,
and pending prompts. A connection whose keys were chosen with **Send selected
keys** is authorized for those keys for the lifetime of that connection. An
active timed or session destination selection authorizes its keys for the
destination while active. When such a key is usable (unprotected or already
decrypted), the service worker signs immediately without opening the
confirmation window. Other sign requests open the confirmation window, which
shows the verified destination fingerprint and a forwarding notice when
applicable.

### Key decryption

Password-protected keys are decrypted only in the signing confirmation window,
per user request. Selection of a key never decrypts it, and a decrypted key is
never selected automatically. The confirmation window offers:

- **Decrypt once** — asks for the key password, signs this request, and
  forgets the decrypted key immediately. The next signature asks again.
- **For session** — asks for the key password, signs this request, and
  keeps the decrypted key in worker memory until you lock the vault, choose
  **Forget all** in the side panel, or Chrome/extension restarts.
- **Timed: Nm** — the same for the configured **Timed key
  decryption duration**, enforced with a monotonic deadline. This setting is
  independent of the timed destination selection duration.

A decrypted key skips the signing confirmation only when the connection was
authorized from the picker or an active timed or session destination selection
covers it; otherwise every signature opens the window, which then only offers
**Allow once** (no password) and **Reject**.
Unprotected keys have no decryption lifetime choice. The side panel
lists currently decrypted keys with their remaining time; **Forget all** and the
toolbar action's right-click menu **Forget passwords and decrypted keys** clear
them without affecting key selections. Locking, deleting the key, the vault
being replaced, and an agent disconnect also clear decrypted keys. Key passwords
are never stored.

Limits of this model:

- The binding proves that the agent connection participated in a key exchange
  with that host key. It does not attest the host name or the software running
  there; a selection is tied to the fingerprint, so a rebuilt or rekeyed server asks again.
- A local process that connects to the agent socket without a binding is treated
  as unbound, just like `ssh-add`. The picker still asks before any keys are
  returned, but the agent cannot identify the process; set **Clients with no
  destination** to **Offer no keys** if you want the agent usable only with
  verified destinations (then `ssh-add -l` shows nothing).
- Because unbound clients also prompt, `ssh-add -l` and similar non-interactive
  commands wait for the picker and receive no keys if it is denied, closed, or
  ignored until the timeout.
- A failed or unsupported host key verification falls back to the unbound
  picker; it is never treated as a trusted destination.
- The 120-second picker timeout and the 125-second agent timeout mean an ignored
  prompt advertises no keys; it never falls back to "all keys".

## Optional KeePassHelper integration

If the [KeePassHelper Password Manager](https://webextension.org/listing/keepass-helper.html)
extension (version 1.0.3 or newer; saved-automation delivery requires 1.0.7
or newer) is installed and enabled, an icon button appears inside the
password field:

- on the master-password field in the signing confirmation window;
- on the master-password field when unlocking the vault;
- on the master-password field in the vault creation form, where it fills both
  master-password fields.

The button's tooltip and accessible name describe its action. It only fills the
password fields. It never submits a form, unlocks the vault, or approves a
signature; you still review the filled field and choose the action explicitly.
The button is hidden when KeePassHelper is not available. No additional
manifest permission is requested.

Clicking the button opens KeePassHelper's own credential picker without a
prefilled search query. Type the entry title or URL directly in KeePassHelper's
search field, select an entry, and press **Password** (not Username or Both).
Only the returned password is used. KeePassHelper may also send usernames,
string fields, or submit messages for the selected entry; this extension
discards them. If the picker is closed before a password is returned, nothing
is filled or saved. Libre SSH Agent does not store search queries; passwords
are still never stored.

Requests send a stable KeePassHelper `automationKey`: `libre-ssh-agent:master`
for the vault master password and one per SSH key id. With KeePassHelper 1.0.7
or newer, choosing **Save and deliver** in its credential picker lets later
clicks fill the password without opening KeePassHelper's window. Libre SSH Agent
still only fills the field; it never creates the vault, unlocks it, or approves
a signature on its own. Saved automations are reviewed or removed in
KeePassHelper under **Options → Automatic access for extensions**. Deleting an
SSH key does not remove its KeePassHelper entry, but that automation is never
reused because key ids are never assigned again.

The integration talks directly to KeePassHelper through Chrome's cross-extension
port API and requires no helper binary or native host changes. Closing or
cancelling the request disconnects the port, which closes KeePassHelper's
picker window.

### Extension IDs and custom overrides

The extension detects the browser and uses the official KeePassHelper ID for it
by default:

| Browser | Default KeePassHelper ID |
| --- | --- |
| Chrome / Chromium (including Brave and Vivaldi) | `jgnfghanfbjmimbdmnjfofnbcgpkbegj` |
| Edge | `bfmglfdehkodoiinbclgoppembjfgjkj` |
| Firefox | `{69ef9498-0139-43e4-97b8-942982ac9158}` |
| Opera | none (the Opera listing is an older build without credential sharing) |

Open **Settings** from the side panel header (or Chrome's extension details
page; the page is registered as the manifest `options_ui`) to override the ID.
A custom ID is useful for KeePassHelper installed from another store, a
different browser family, or an unpacked build. Leave the field blank or press
**Use browser default** to return to the detected default. Custom IDs must be a
Chromium extension ID (32 letters `a`–`p`) or a Firefox-style add-on ID such as
`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`. The custom ID is stored locally under
`preferences` in `chrome.storage.local`; it is editable while the vault is
locked and does not affect KeePassHelper automation entries.

Agent settings, including the independent **Timed destination selection
duration** and **Timed key decryption duration**, and the active **Destination
selections** with their **Remove** action live on this Settings page. They are
plaintext local metadata, so the page can view and change them while private
keys are locked. Only creating a vault is required first. The side panel is
reserved for the Agent status, decrypted keys, and keys. The
**Vault security** section lets you enable or disable the 15-minute
auto-lock without unlocking the vault; it is off by default, so the vault stays
unlocked until you lock it or close Chrome. The Settings page is opened in its
own tab with `chrome.runtime.openOptionsPage()`.

The same page offers **Export backup** and **Import backup**. Exporting asks for
the current master password and downloads an encrypted copy of all local
extension data. The backup password is therefore the master password in effect
at export time; it is not stored, and there is no recovery if it is forgotten.
Importing asks for that backup password, shows a warning that current data will
be replaced, and requires the backup to be the current format version. After a
successful restore the vault is locked, so unlock it with the backup's master
password. A backup exported before a master-password change still uses the old
password.

## Requirements

- Chrome 137 or newer (Ed25519 in WebCrypto), Linux or macOS.
- Node.js 20+ with npm (tested with Node 26).
- OpenSSH 8.2+ is recommended for destination-aware key selection and needed
  for the optional real-client integration test. Older or non-OpenSSH clients
  are handled by the "Clients with no destination" policy.

Windows is intentionally unsupported for now. ECDSA P-256/P-521 agent keys,
FIDO keys, SSH certificates, and plaintext export of key-password-protected
keys are not implemented. Agent keys support Ed25519, ECDSA P-384, and RSA.
Host *keys* of type Ed25519, RSA, and ECDSA P-256/P-384/P-521 are supported for
verifying `session-bind`.

## Install and run

```sh
npm install
npm run fetch-native-client   # downloads pinned upstream native-client into third_party/ (not in git)
npm run build                 # bundles the extension (embeds native/agent-server.js)
npm run setup                 # installs the stock native-client host for Chrome-family browsers
```

`third_party/native-client/` is not tracked in git. `npm run fetch-native-client`
downloads the pinned upstream commit into that directory; it is required for
`npm run setup` and the native-client tests, but not for `npm run build`.

`npm run setup`:

1. invokes the vendored native-client installer with `--browsers=chrome`. This
   installs the stock `com.add0n.node` host for Chrome-family browsers with all
   stock Chrome products in `allowed_origins`. Chrome assigns the unpacked
   extension's ID, so you must add `chrome-extension://<id>/` to the host's
   `allowed_origins` yourself (or reinstall with native-client's
   `--chromium-ids=<id>`).
It does not write a fixed shell snippet because each browser profile generates
its own unique socket path. Copy the export command from the side panel or the
generated path from the **Settings** page. If an old
`~/.config/libre-ssh-agent/env.sh` or `~/.config/chrome-ssh-agent/env.sh` exists,
remove or update it; those files point at the old shared socket path.

`--skip-native-client` skips step 1 when you already manage the native host (for
example with upstream native-client's installer and `--chromium-ids`).

Then:

1. Open `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**,
   and select `dist/extension`.
2. Copy the extension ID Chrome assigns (32 letters `a`–`p`), then add
   `chrome-extension://<id>/` to `allowed_origins` in the `com.add0n.node`
   native host manifest (or reinstall the host with native-client's
   `--chromium-ids=<id>`). Moving `dist/extension` changes the unpacked ID;
   update the whitelist if you move it.
3. Open the extension side panel (click the toolbar icon). Create a master
   password and unlock the vault.
4. Confirm the **Agent** card shows **Online**, expand it, and copy the
   `SSH_AUTH_SOCK` export command. To make it persistent for terminals, add that
   export line to your shell profile. Open a new terminal (or source the line).
   Apps started earlier must be restarted to inherit the variable.

   To use the extension only for selected hosts without replacing the default
   `SSH_AUTH_SOCK`, set `IdentityAgent` per host in `~/.ssh/config` instead:
   ```sshconfig
   Host github.com
     IdentityAgent /tmp/libre-ssh-agent-0123456789abcdef01234567/agent.sock
     IdentitiesOnly no
     IdentityFile none
   ```
   Use the socket path shown in the **Agent** card, replace `github.com` with the
   host that should use this agent, and place the block before catch-all
   `Host *` entries. `IdentityFile none` ignores local `~/.ssh` keys for that
   host; remove any other `IdentityFile` lines matching it, since those
   accumulate. Other hosts continue using the default ssh-agent.
4. Add a key in the side panel: generate one or import an OpenSSH private key
   from a file or by pasting it. Encrypted imported keys need no passphrase at
   import; enter the passphrase only when signing with that key. Click **Copy
   key** to copy the public key and install it on the remote service. To use a
   key outside the agent, Shift+click **Copy key**; it asks for the master
   password again and copies an encrypted OpenSSH key when the key has a key
   password.
5. Run `ssh-add -l` to confirm the key is listed; the picker opens because
   `ssh-add` has no verified destination, so select your key (unless **Clients
   with no destination** is set to **Offer no keys**). Then use `ssh` or `git`.
   When `ssh` connects to a destination, a destination window lists your keys:
   choose which ones that host may see and choose **Send selected keys**,
   **Send for session**, or **Send timed**. **Send selected keys** authorizes
   the chosen keys on that connection without further confirmation windows;
   **Send for session** and **Send timed** keep allowing them across
   connections until the grant ends (protected keys still ask for their
   password when not decrypted). Open the
   **Settings** page to remove active destination
   selections, change selection and decryption behavior, configure the SSH agent
   socket path, or configure a KeePassHelper extension ID.

The socket exists only while Chrome is running with the extension's service
worker connected to native-client. Closing Chrome, reloading the extension, or
an agent failure removes or retires the socket; the worker reconnects and
restarts the native agent automatically (backoff plus a 30-second alarm
fallback). If Chrome was killed hard, a stale socket file is replaced at the
next start only after a connection probe confirms nobody is listening. Locking
the vault does not remove the socket or stop the agent; it only withholds key
material and triggers the unlock popup when a client asks for keys or a
signature.

On first start each browser profile generates one unique socket path and reuses
it across restarts. This lets multiple Chrome profiles run the extension side by
side. The path is stored locally and is not included in encrypted backups, so
restoring a backup on another profile cannot cause a socket collision. The
**Settings** page shows the active path and lets you configure a different
absolute path or generate a new unique path; saving restarts the native agent.
A custom path must be in a directory owned by you that is not group/world
writable, and the full path must be at most 100 bytes.

### Uninstall

```sh
npm run uninstall
```

This removes any legacy env snippet. It leaves the shared `com.add0n.node` host in
place (remove it with native-client's own installer if nothing else uses it) and
does not touch the stored key record in Chrome. Remove the extension from
`chrome://extensions` to delete the keys and settings.

## Security model and limits

- Only private key material is encrypted. The record's salt/KDF header and key
  check value are plaintext, and key names, public keys, fingerprints, timestamps,
  destination selections, and agent settings are local metadata. They provide
  no confidentiality or tamper protection. An application or process able to
  write extension storage can change agent policy; it still cannot decrypt
  private keys without the master password. Each private key has a separate AES-256-GCM ciphertext with a unique
  IV and authenticated data bound to its key id, format, algorithm, and
  fingerprint, so ciphertexts cannot be moved between records undetected.
- Key passwords are never stored. Password-protected imported and generated
  keys hold encrypted OpenSSH text (bcrypt KDF + AES-CTR) inside their
  master-key ciphertext, and the key password is requested only inside the
  signing confirmation window. Decrypted signing keys are non-extractable
  WebCrypto `CryptoKey`s. For one signature only they are discarded immediately
  afterward; when you choose a timer or session lifetime they stay only in
  worker memory until that lifetime ends or is revoked. Keys from older records
  that used Argon2id + AES-GCM wrapped JWKs remain readable and usable.
- Destination selections are keyed by verified host key fingerprints and live
  only in worker memory; they are cleared by locking, expiry, removal, or a
  worker restart. A host key blob is verified before its fingerprint is used.
  Timed and session selections trade per-signature approval for time-boxed
  authorization: while active, any connection that presented that verified host
  key can use the selected keys without a confirmation prompt until the
  selection ends. **Send selected keys** makes the same trade for the lifetime
  of one connection. Use short durations and remove selections when done. Older
  vaults' permanent host mappings remain readable for backup compatibility but
  no longer grant keys.
- After unlock, private JWKs exist only in service-worker memory. Signing keys are
  imported as non-extractable WebCrypto `CryptoKey`s. No key material is written
  to `storage.session`, IndexedDB, or logs. native-client receives only public
  key blobs, signing payloads, flags, and signatures. Extension pages receive only
  public metadata, except during an explicit **Copy private key** export: the
  prepared OpenSSH text is held in a one-time worker-memory ticket for at most 60
  seconds, returned only to the side panel after master-password re-entry and a
  second confirmation click, and cleared on use, cancel, rename/delete, or lock.
  The side panel passes it directly to the system clipboard without rendering or
  storing it. Other applications and extensions can read the clipboard, and it is
  not cleared automatically.
- Private-key export RPCs are accepted only from the side-panel page, and
  password-protected keys are never exported in plaintext: they are copied as
  encrypted OpenSSH text and still require their key password.
- Backup export/import RPCs are accepted only from the options page. The backup
  password is verified or used only inside the service worker and is never
  stored or logged. The outer file reveals no key names, public keys,
  destinations, or KeePassHelper IDs; all of that is inside the
  authenticated AES-256-GCM ciphertext, and the Argon2id header is bound into
  the authenticated data. Wrong passwords, tampered ciphertext/headers, and
  unsupported versions are rejected before storage is changed. Import replaces
  the vault and preferences together, ignores legacy saved-query data from
  older backups, and locks any active session.
- A lock or unlock during an in-flight signature causes that signature to be
  discarded instead of delivered.
- Generated socket directories are mode `0700` and sockets are mode `0600`.
  Custom socket paths are validated inside the agent: the parent directory must
  be owned by the current user, must not be a symlink, and must not be writable
  by group or others. This keeps other OS users out. It does **not** distinguish
  processes running as the same user; any same-user process can connect and
  request a signature, and the prompt cannot show which one asked.
- Extension pages never load remote code. The CSP is
  `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'`; the WASM allowance is
  needed for the bundled Argon2id implementation. There are no content scripts,
  no host permissions, and no `externally_connectable` entries. The extension
  requests `contextMenus` for the toolbar action's **Forget all key selections**
  and **Forget passwords and decrypted keys** menus; neither grants access to
  page content.
- The decrypted-key cache is keyed by key id and lives only in worker memory. It
  is cleared on lock, **Forget all**, key deletion, agent disconnect, vault
  replacement, or worker restart, and on its timer for timed decryption.
  Destination selections also live only in worker memory, are cleared on lock,
  expiry, removal, key deletion (when no selected key remains), **Forget all
  key selections**, or worker restart, and are never persisted. Per-connection
  picker authorizations are cleared on disconnect, lock, replacement, agent
  disconnect, **Forget all key selections**, or a new prompt. Decrypted key
  material is never persisted.

**Out of scope:** same-user malware, debuggers, keyloggers, browser profile
theft, or an attacker who knows the master password are not prevented. A
malicious local process can request signatures; without per-app identity it must
be caught by your decision to reject or by the key being locked. App sandboxes
that give a process a private `/tmp` (for example Flatpak/Snap apps with private
tmp) cannot see the socket; launch SSH/Git outside such a sandbox or arrange
access to the socket path.

The stock native-client host is shared with other whitelisted stock products and
offers broad commands to them. This design does not rely on that host for
isolation: private key material is encrypted, and the signature approval and
key-selection and decryption checks are enforced in the extension service worker. Any code the host
runs has the same OS-user access to the socket as any other local process.

## Development

```sh
npm run typecheck          # tsc --noEmit
npm test                   # unit tests + native-client agent + service-worker tests
npm run build              # icons, embed agent script, extension bundle
```

The agent script `native/agent-server.js` is embedded into
`src/background/agent-script.generated.ts` by `scripts/embed-agent.mjs`; both
`npm run build` and `npm test` regenerate it. Edit `native/agent-server.js`, not
the generated file.

The master icon `icon.svg` is rasterized into
`src/ui/data/icons/icon-{16,32,48,64,128,256,512}.png` by `scripts/build-icons.mjs`.
It also generates `icon-32@2x.png` and `icon-48@2x.png` for the side-panel and
options-page `<img>` elements, which use `srcset` so high-density displays pick
the sharper asset while the HTML `width` and `height` keep the same layout size.
Edit `icon.svg`, not the generated PNGs.

`npm test` includes:

- Ed25519/ECDSA P-384/RSA generation, SSH wire/signature encodings, and flag
  enforcement.
- Argon2id/AES-GCM private-key envelope round-trips, key-check password
  verification, tamper/swapped-ciphertext rejection, and validation/defaults for
  destination mappings and agent settings.
- `tests/backup.test.ts`: encrypted full-backup round trips, metadata
  confidentiality, fresh salt/IV generation, wrong-password rejection, tamper
  detection for ciphertext and encrypted headers, malformed/oversized files,
  unsupported versions, and strict validation of vault and preference data.
- Encrypted OpenSSH generation and inspection without a passphrase,
  wrong-password rejection, legacy wrapped-key validation, and record schema
  validation for protected keys.
- `session-bind@openssh.com` host key signature verification, including Ed25519,
  ECDSA P-256/P-384, and rejection of tampered inputs.
- OpenSSH import for unencrypted and encrypted Ed25519/ECDSA P-384/RSA fixtures
  (`tests/fixtures`, generated with `ssh-keygen` for test use only), with
  fingerprints checked against `ssh-keygen -lf`, plus passphrase-required and
  wrong-passphrase error codes used when decrypting protected keys.
- `tests/agent.test.ts`: spawns the **stock** `third_party/native-client/host.js`,
  sends it the same `script` command, permissions, and agent source the extension
  uses, and talks the real SSH agent protocol through native-client's script VM.
  It covers identity listing, signing, unsupported-message refusal, client
  disconnect cancellation, real `ssh-add -l` when OpenSSH is installed, socket
  cleanup on host exit, and stale-socket recovery after a hard-killed host. The
  native-client tests are skipped when `third_party/native-client/` is absent
  (run `npm run fetch-native-client` to enable them). It
  also covers `session-bind`/`query` handling, forwarding the binding to the
  extension, caching the selected identities per socket, and refusing a sign
  request for a key the connection never advertised.
- `tests/sw.test.ts`: loads the real service worker against a minimal in-memory
  Chrome API mock. It covers vault creation/unlock/lock, per-key private material
  encryption with plaintext metadata, locked-mode settings edits, key generation,
  locked signing refusal, confirmation window lifecycle, allow-once, reject,
  queued requests, window-close denial, disconnect cancellation, and key
  deletion. It also covers destination prompts, send once, send timed and send
  session selections, automatic signing under active destination selections and
  send-once picker choices, confirmation returning after expiry or removal,
  denying with no keys,
  sign-time `not-selected` enforcement, destination verification failures
  opening the unbound picker,
  forwarding refusal, quiet listing for active selections, the unbound picker,
  `offer-all`, and `none` policies, policy-change sign enforcement, lock
  clearing selections, password-protected key signing (selection without
  passwords, missing and wrong passwords, decrypt-once without caching,
  independent session/timed decryption with in-memory key caching, forgetting
  and expiry), disconnect/close cancellation, and options-page-only encrypted
  backup export/restore (including failed-restore isolation, full storage
  replacement, session locking, and state broadcasts).

Layout:

```
src/background/      service worker, native-client transport, generated agent source
src/shared/          SSH wire/public key codecs, OpenSSH import, host-key verification, protocol types
src/vault/           Argon2id + AES-256-GCM per-key private material storage
src/ui/              shared theme, icons, and helpers; data/<ui>/ holds each UI page's html, css, and ts
native/agent-server.js  SSH agent server executed inside native-client's script VM
scripts/             build, icons, agent embed, setup, uninstall
third_party/native-client/  stock upstream host and installer, pinned commit (not in git; fetched by script)
third_party/list-view/  MPL-2.0 license and provenance for the picker list fork
tests/               Node tests and OpenSSH fixtures
```

Pinned upstream: commit `9138814987f69b3bef4be426bb2da74e9b9d307b`
(see `scripts/fetch-native-client.mjs`). The stock host's
`script`/`post-message` session is internal to `host.js`, not part of its README;
`tests/agent.test.ts` proves the pinned version supports it, and `npm run setup`
installs only that pinned stock host.

### Manual Chrome smoke test

Automated tests cover private-key storage, crypto, native-client script agent, real OpenSSH
client listing, and service-worker approval logic under a mock. A real Chrome run
is still required to validate chrome-specific behavior (service worker
keep-alive, window focus, storage):

1. Load `dist/extension` and add the extension ID shown by Chrome to the
   `com.add0n.node` host's `allowed_origins`.
2. Create a vault; confirm it becomes **locked** after closing/reopening Chrome,
   and that wrong passwords fail without clearing the vault.
3. Generate an Ed25519 key, copy its public key, run `ssh-add -l` (picker opens
   with all keys and nothing selected; choose the key, then it is listed and
   `Online`), then run a signing flow such as `ssh -T git@github.com`:
   - generate a key with an optional key password: its card shows a **Password**
     badge, it is listed and offered normally, and signing opens the
     confirmation dialog with a key password field; missing or wrong passwords
     fail while keeping the request pending, the correct password signs once
     and is never stored, and the next signature asks again;
   - on first contact with a real SSH server, the destination picker lists the
     key with nothing selected; deny → authentication fails and no keys are
     advertised; choose **Send for session** or **Send timed** → the server
     appears under **Settings → Destination selections**, the next connection
     skips the picker, and signatures with the selected key complete without a
     confirmation window (a protected key still asks for its password first);
     after removing the selection or letting it expire, the confirmation window
     and its host key fingerprint return;
   - unbound picker (for `ssh-add -l` or a failed verification) shows no host
     fingerprint/type, warns that the client is unidentified, and offers no
     keys on deny/close/timeout; **Offer no keys** suppresses the picker
     entirely and **Offer all keys without asking** lists every key without a
     picker;
   - reject → authentication fails, prompt disappears;
   - allow once → signature completes and no decrypted key is retained;
   - decrypt for session (**For session**) → a second signature with the same key still opens the
     confirmation window unless this connection was authorized from the picker
     or an active destination selection covers the key; the window no longer
     asks for the password. **Lock** or **Forget all** makes the password prompt
     return.
4. Close the confirmation window while a request is pending → request is denied
   and no new prompt opens until another client asks. Close the destination picker
   → the client receives no keys. Connect to a second server → the picker starts
   with no keys selected; reconnect to a destination with an active timed or
   session selection → its keys are listed with no window and sign without a
   confirmation window.
5. Close Chrome → the native host exits and removes the socket; reopen Chrome
   with the extension → socket returns and the vault starts locked.
6. Kill Chrome with `SIGKILL` → on next start the native agent replaces the stale
   socket and reports **Online**.

Status of this checkout's verification: all Node tests, including the stock
native-client script agent test with real `ssh-add -l`, the session-bind and
per-connection selection test, and the service-worker destination/approval mock
test, pass on Linux. The real Chrome UI/service-worker keep-alive manual smoke
test above has not been run here because no Chrome binary is available, and an
end-to-end real-SSH-server `session-bind` exchange through Chrome has not been
exercised in a browser here.
