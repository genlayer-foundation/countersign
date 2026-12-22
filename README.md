# Countersign

> **Alpha.** Use it alongside your normal checks, not instead of them.

Stage a transaction on one machine, read what it does on a second device, and match the hash on the hardware wallet.

A hardware wallet that cannot decode a call shows only a hash. A hash proves nothing unless the expected value reaches you by a path that does not run through the machine asking for the signature. Countersign gives you that path.

## How it works

1. **Stage** (`csign stage`, on the computer). Builds the transaction with every field fixed: nonce, gas limit, fees. Simulates it. Signs nothing.
2. **Show** (`csign show`). Displays the raw transaction as an animated QR code. Only the transaction fields cross; a bundle carrying any other field is refused by the verifier, so no label or description from the computer can reach it.
3. **Verify** (the page in `web/dist/verify/index.html`, on a phone). Recomputes the hash with its own code, decodes the call and any batch inside it, shows every address in full, and remembers which addresses this phone has checked before.
4. **Sign** (`csign sign`). One flow: shows the QR while the hardware wallet waits with exactly the staged bytes; once approved on the device, keeps the result only if it equals the staged transaction field by field, and publishes it.

It covers Ethereum, Base, BNB Chain, X Layer, the GenLayer chain, Arbitrum One, OP Mainnet, Polygon, Gnosis, Avalanche, Linea, Scroll, zkSync Era, Celo, Mantle, Sonic, Unichain, World Chain, Berachain, Ink and Monad, with Safe's service on each, and two testnets, Ethereum Sepolia (`--chain sepolia`) and Base Sepolia (`--chain base-sepolia`), also with Safe's service. The phone names a testnet with "(testnet)" wherever it names the chain. `csign` without arguments lists the names, the testnets on their own line. Any other EVM chain works by its id: `--chain <id> --rpc-url <url>`, with `--safe-service <url>` for a Safe service; the phone shows such a chain by its number.

It handles plain transactions, Safe owner signatures, Safe executions (an execution is a plain transaction to the Safe; the verifier unpacks the Safe transaction inside it, recovers who signed, and shows both hashes), EIP-712 typed data (the phone shows the domain and every field of the message, and the domain hash and message hash the device shows; a Safe delegate registration and ERC-2612, DAI and Permit2 permits are described in plain words), signed messages (EIP-191, shown as text or hex) and Safe messages (an owner's signature on a message in the Safe's name, posted to Safe's service). A Safe rejection is named as one.

The QR format is small and open: any program can show it and any program can read it. It is written down in [PROTOCOL.md](PROTOCOL.md), so a wallet manager or a Safe front end can emit it and use the same verifier, and other verifiers can be written.

## Security model

**The threat.** The computer that prepares the transaction is wrong or compromised: an agent that built the wrong call, a swapped address, malware that changes the transaction before it reaches the wallet.

**What you trust.**
- The hardware wallet: its key, and what its own screen shows.
- The phone and the verifier page on it. The page computes the hash with code that shares nothing with the computer's.
- Your own eyes on two screens.

**What you do not need to trust.** The computer, the agent, `csign` itself, or anything they print. Only the raw transaction fields cross to the phone; a bundle carrying any description or label is refused.

**Why it holds.** The wallet signs exactly the bytes whose hash it displays. The phone shows what those bytes do and what their hash is. If the two hashes match, what you read on the phone is what gets signed, whatever the computer did. To cheat, an attacker has to control the computer and the phone at once.

**Where it does not hold.**
- The wallet shows no hash. A Ledger shows none for a transaction it cannot decode unless the hash display setting is on. Then the device confirms only the sender and the fee.
- The key lives on the computer or in a cloud service. There is no second screen, so the phone is a reading aid against mistakes and nothing more.
- You do not actually compare, or you approve a transaction you do not understand. The phone decodes the call; it does not judge whether it is a good idea, and it does not simulate what the contract will do.
- The verifier page itself is malicious. It pins itself on the phone and warns on change (see below), but the first load on a phone trusts the server.
- A wrong ABI from a lookup service can mislabel arguments. It cannot change the hash, and every decode says where its names came from.

## Setup

1. Install Node 20 or later and Foundry (`cast`).
2. `npm install -g csign`. This gives you the `csign` command.
3. On your phone, open the verifier page, add it to the home screen, and from then on open it from that icon only. Address: https://countersign.genlayer.foundation/verify/ (built by Cloudflare Pages from this repository's `main` branch; `npm run build` prints the hash of the file it should be serving).
4. On a Ledger: open the Ethereum app, go to Settings, and turn on the option to always show the transaction hash. Without it the device shows no hash for a transaction it cannot decode, and there is nothing to match. Use Ethereum app 1.24.0 or later: earlier versions left the hash out of token transfers and approvals.

## Use

```
npm install && npm run build          # builds web/dist: verify/index.html (the verifier, one self-contained file) and the landing page
csign stage tx --chain base --from 0x… --to 0x… --path "m/44'/60'/1'/0/0" --sig 'transfer(address,uint256)' -- 0x… 1000000000000000000
csign stage tx --chain base --from 0x… --path "m/44'/60'/1'/0/0" --create --code-file out/Hook.sol/Hook.json --sig 'constructor(address,uint256)' -- 0x… 5   # deploy a contract
csign stage safe-exec --chain eth --from 0x… --path "…" <safeTxHash>
csign stage safe-sign --signer 0x… --path "…" request-payload.json
csign stage typed-data --signer 0x… --path "…" typed-data.json   # EIP-712; csign sign writes the signature to a file, posts nothing
csign stage message --signer 0x… --path "…" --text "Sign in to …"   # EIP-191; also --file or --hex
csign stage safe-message --chain eth --safe 0x… --signer 0x… --path "…" --text "…"   # or --typed-data file; csign sign posts it to Safe's service
csign sign <id>      # QR and device together, then publish. `csign show <id>` shows only the QR.
csign send --chain base --from 0x… --to 0x… --path "…" --sig 'transfer(address,uint256)' -- 0x… 1000000000000000000   # stage and sign in one, when you type the command yourself
csign stage tx --chain 1101 --rpc-url https://… --from 0x… --to 0x…    # a chain csign does not list, by its id; fees come from its node
csign stage tx --chain polygon --legacy --from 0x… --to 0x…            # a legacy (type 0) transaction
```

### Safe's API key

Safe's transaction service limits requests made without an API key; past the limit it answers HTTP 429 and `csign` stops with a message saying so. `csign` reads Safe's service when it stages a `safe-exec`, when it checks a `--safe-service`, and when it posts an owner's signature or a Safe message (`csign sign`, `csign publish`). A key is optional: get one from Safe's developer portal (https://developer.safe.global) and give it in the `SAFE_API_KEY` environment variable for the commands that need it.

```
SAFE_API_KEY=… csign publish <id>
SAFE_API_KEY="$(security find-generic-password -s safe-api-key -a safe-api-key -w)" csign publish <id>   # macOS, key kept in the keychain
```

With the variable set, every request to Safe's service carries `Authorization: Bearer <key>`. `curl` gets that header on its standard input, so the key never appears on a command line (where other users of the machine could read it with `ps`); `csign` does not print it, log it, or write it into a bundle, record or signature file. It is sent only to `https://api.safe.global`. A `--safe-service` on another host does not get it, since that may not be Safe's; to send it there too, name the host (`host` or `host:port`) in `SAFE_API_KEY_HOSTS`, comma-separated. Without the variable nothing changes. The first form above leaves the key in your shell history; the keychain form does not.

### The QR in a terminal

The terminal QR draws two rows of the code in each line of text. If the terminal's line spacing is above 1.0, or its font draws block characters shorter than the line, white gaps appear between the lines and the phone cannot read the code (or reads only some frames). Set the line spacing to 1.0, or use `--qr-window`, which shows the same frames as a page in a window. The footer under the code says this too.

### Running csign from an agent or script

An agent runs `csign stage …` and then `csign sign <id>`. With no terminal on screen, `csign sign` does not draw the QR in its output: it writes the same frames into one page, opens it in a window (`open`, `xdg-open` or `start`) and prints the page's path, so an agent can also show it in its own browser. The page is a single offline file in a private temporary folder; its content policy lets it load nothing, and it is deleted when signing ends, fails or is cancelled. `--qr-window` asks for the window from a terminal too; `COUNTERSIGN_OPENER=<program>` opens it with another program, and `COUNTERSIGN_OPENER=` (empty) only prints the path.

The person scans the window with the phone and approves or rejects on the hardware wallet, as from a terminal: the device is what waits for them, and nothing is signed until they confirm there. A signer without a screen of its own (a keystore, a cloud key, `--interactive`) has nothing that waits for the person, so without a terminal `csign sign` refuses it and says to run the command in a terminal. `--no-show` shows no QR anywhere; it is for a person who checks the transaction another way, and with such a signer it signs without asking.

The phone needs the page over HTTPS for the camera to work. Without a camera, `csign show <id> --frames` prints the frames as text for the page's paste box.

## The page saves itself on the phone

The verifier page is the one piece everyone loads from one place, so it protects itself as far as a web page can:

- On first use it saves a copy on the phone and from then on runs only that copy, with or without a network. The copy is saved only if it matches the hash it was published with.
- When the server has a different version, the saved copy notices, shows both hashes, and keeps running until you accept the new one. The notice links to `web/page-hash.txt` in this repository, which holds the hash of the page built from that commit; `npm run build` reproduces it.
- If the saved copy is replaced without your accepting it while the page is open, the page says so. A server set on replacing it can still do so (it can serve a worker that takes over and reloads the page), so treat this as protection against quiet or accidental changes. What stops a swapped page from getting a bad transaction signed is the other half of the pair: it cannot change the bytes the wallet signs without the computer's help.
- The hash of the running copy is always at the bottom of the page.
- The verifier has its own version number (`web/src/VERSION`), raised only when its source changes. A new release of the `csign` command does not change the page, its hash or its IPFS address.
- The verifier lives under `/verify/` and its hash covers that one file. The landing page at the top of the site is separate, runs no scripts and can change without changing the verifier.

Add the page to the home screen and open it only from that icon. On an iPhone the home-screen copy has its own storage, is not cleared after a week without use, and holds your address names; a link someone sends you opens a different, empty copy where every address shows as new.

What this does not cover: the very first load on a phone, and a phone whose browser data was wiped. Both start from trust in the server.

### The same page on IPFS

Each build also works out the IPFS address of the verifier folder (`web/ipfs-address.txt`), and the release job pins that folder. An IPFS address is a hash of the contents, so it can only ever show that exact page: nobody who takes over the site, the domain or this repository can change what it serves. Open `https://<address>.ipfs.dweb.link/` on the phone and add it to the home screen. The gateway's own script fetches the pieces and checks them against the address in the browser.

What changes there: the page keeps no saved copy of its own (the footer says it was opened from IPFS), a new verifier version is a new address you move to yourself, and the list of addresses the phone has checked starts empty at each new address. What you rely on instead of this site is the gateway that serves the checking script.

### Updating the verifier

The copy on this site updates in place: it shows both hashes and waits for you to accept.

A copy opened from IPFS never changes. When a newer verifier exists it says so (it reads `web/verifier.json` from this repository, only while lookups from the phone are switched on) and sends you here. To move to it:

1. Read the new version, page hash and IPFS address in [`web/verifier.json`](web/verifier.json). They are written by the build; `npm run build` on a checkout reproduces them.
2. On the phone open `https://<ipfs address>.ipfs.dweb.link/` and add it to the home screen. Its name carries the version, for example "Countersign 4", so old and new can sit side by side.
3. In the old copy open "Address list" and copy it; in the new copy paste it and bring it in.
4. Delete the old icon.

## Signers

Signing other than on a Ledger or a Trezor goes through Foundry's `cast`, so any wallet it drives works: `--ledger` (default) or `--trezor` with `--path`, `--account`/`--keystore`, `--aws`, `--gcp`, `--turnkey`, `--interactive`. Raw keys and seed phrases on the command line are refused.

With a Trezor (`--trezor`), `csign` signs through `trezorctl`, the command-line tool of Trezor's `trezor` Python package (`uv tool install trezor` or `pipx install trezor`). `cast` cannot talk to the Trezor Safe 7, which uses the newer Trezor Host Protocol; `trezorctl` reaches every current model. Before the QR appears, `csign` opens one session (a pairing code, a PIN on a Model One, or a passphrase is asked for here, once), reads the model and checks that the address at the path is the expected signer; a wrong account or passphrase wallet stops it there. Transactions go to `trezorctl ethereum -a sign-tx` with every field as staged (a legacy one with its gas price), and `-a` fetches Trezor's signed definitions of the network and the token from data.trezor.io, so the device names the coin and the token instead of "UNKN". Safe owner signatures, typed data and Safe messages go as typed data, with the message hash added so that firmware 2.9.1 and later shows it (see below); a Model One, which has no full typed-data mode, signs by the domain and message hashes and shows both. A message goes as text to `trezorctl ethereum sign-message`; `trezorctl` takes only text and would change other bytes, so a message that is not plain UTF-8 text is refused before the device is asked. A set-code transaction is refused: `trezorctl` signs an EIP-7702 authorization, not the transaction that carries one. The result is checked exactly as on a Ledger: a transaction must equal the staged one field by field and come from the sender, a signature must come from the owner over the staged hash, or nothing is kept or published. Quit Trezor Suite first: it holds the device while it runs, and the tool stops if it finds it open. Without `trezorctl`, or with `--via-cast`, `--trezor` goes through `cast`, which works only with older Trezors.

Account numbers differ between the two makers. Trezor Suite's "Ethereum #1, #2, …" are `m/44'/60'/0'/0/0`, `m/44'/60'/0'/0/1`, …; Ledger Live's accounts 1, 2, … are `m/44'/60'/0'/0/0`, `m/44'/60'/1'/0/0`, …. `--mnemonic-index n` follows each maker (and `cast`): `m/44'/60'/0'/0/n` on a Trezor, `m/44'/60'/n'/0/0` on a Ledger. With `--path` give the full path.

With a Ledger, transactions do not go through `cast`: `csign` talks to the device's Ethereum app over USB itself (`cli/ledger.mjs`, using `node-hid`). For a transfer or approval of a token on Ledger's list it first gives the device Ledger's signed description of that token, so the device shows the token, the amount and the recipient on its own screen. The device checks that description against Ledger's key; the computer cannot make one up. A token Ledger does not list (GEN, as of 30 Nov 2026) is signed as before, and the thing to match is the hash, which the Ethereum app shows for token calls only from version 1.24.0. `csign ledger` lists the connected devices with app version and address, and picks nothing: at signing, the device is chosen by the sender address. `--via-cast` signs through `cast` as before. Safe owner signatures, typed data, messages and Safe messages go through `cast`, which takes the first Ledger it finds: plug in only the one that holds the owner key (the tool checks this before signing). Close Ledger Live first: only one program can hold the device.

The hash match needs a signer with its own screen. With a hardware wallet the QR and the device prompt appear together. With a key held by the computer or a cloud service there is nothing to compare against, so the tool shows the QR, waits for Enter, then signs.

## What the device shows

What there is to compare depends on the device. From the firmware sources (Trezor core 2.13.2 and Model One 1.15.0, Dec 2026; Ledger as tested above):

| | Ledger (Ethereum app 1.24.0, hash setting on) | Trezor Safe 3, 5, 7 and Model T | Trezor Model One |
|---|---|---|---|
| Plain transfer | recipient, amount, transaction hash | recipient, amount, "Maximum fee"; no hash | "Send *amount* to *address*?", fees |
| Token transfer, known token | token, amount, recipient, hash | token amount and recipient (not the token's address) | same, transfer only |
| Token, unknown | hash | warning "Unknown contract address", that address, the amount in the smallest unit ("Wei UNKN") | amount in "Wei UNKN", no address |
| Other contract call | transaction hash | Safe 5 and 7: "View data and hash" pages the data, then an "ERC-8213 digest" of it. Model T and Safe 3: the data in hex pages, no digest | first 120 bytes of data in hex, then a warning; no digest |
| Legacy transaction (type 0) | as the rows above (not yet run on a device) | as the rows above | as the rows above |
| Set-code transaction (EIP-7702) | cannot sign: the standard build of the app leaves EIP-7702 out; `csign` stops | cannot sign through `trezorctl`; `csign` stops | same |
| Safe owner signature | domain hash and message hash | the chain and the Safe address, the Safe transaction's fields, "Confirm message hash" | "EIP-712 domain hash" and "EIP-712 message hash" |
| Typed data (EIP-712) | domain hash and message hash | the domain fields; the message fields after "Show full message"; "Confirm message hash" (2.9.1 and later; `csign` gives the hash) | "EIP-712 domain hash" and "EIP-712 message hash" |
| Safe message | domain hash and message hash of the `SafeMessage` | the chain and the Safe address, the inner hash as the message field, "Confirm message hash" | both hashes, as for typed data |
| Message (personal_sign) | the message | the text | the text |
| Message that is not text | the message as the app renders it (not yet run on a device) | `csign` refuses it: `trezorctl` takes only text | same |

The phone shows the same hashes, with what each device shows next to them. For typed data whose domain names no chain, the phone says the signature is valid on every chain; with no contract in the domain, that it is not tied to one contract.

Notes on the Trezor:
- No Trezor shows a transaction hash, the nonce or the chain on a send. With Trezor's definition (which `csign` fetches) the amount carries the coin's symbol; without one, "UNKN". The signed result is checked against the staged nonce and chain by `csign`, not by the device.
- The ERC-8213 digest is keccak256 of the data's length as a 32-byte number followed by the data. Choosing "Confirm" on the first "Data" screen skips the data and the digest: choose "View data and hash". Some calls are shown decoded instead (approvals, and contracts with a clear-signing format from Trezor).
- On typed data the device never shows a domain hash or the final hash. For a Safe transaction the message hash it shows is the Safe "message hash", not the Safe transaction hash; the device computes it itself and refuses if it differs from the one `csign` gives. Older firmware shows no hash: compare the domain and message fields with the phone.
- Signing by hashes only (`sign-typed-data-hash`) works on a Model One only; newer models refuse it.

## Other devices

None of these can be driven by `cast`; each would need its own route like the Trezor one (research, Dec 2026, nothing built):
- **Keystone 3 Pro** (air-gapped, QR): no command-line tool. A route would show the request as an animated QR in the terminal (`@keystonehq/bc-ur-registry-eth`, the `eth-sign-request` format) and read the signature back by camera or paste. Its screen shows full typed data with the domain and message hashes and, for a Safe transaction, the Safe transaction hash: the closest match to the phone.
- **OneKey**: its own USB identifiers, so `trezorctl` does not find it. Its Node SDK (`@onekeyfe/hd-core`) and test tool `onekey-hw` sign EIP-1559 transactions, typed data (hash-only on Classic and Mini) and messages; a route would look like the Trezor one.
- **BitBox02**: no general command-line tool; the Python `bitbox02` package signs EIP-1559 transactions, typed data and messages after a one-time pairing. Typed data is shown field by field with no hash; unknown calls as hex.
- **GridPlus Lattice1**: `gridplus-sdk` only, after pairing, and its traffic goes through GridPlus's relay over the internet; large requests are shown as a hash.

## What is tested, and what is not

`npm test` (needs Foundry's `cast` for reads):
- For real transactions on Ethereum and Base, the signing hash computed by the verifier recovers the real sender from the real signature.
- For real Safe executions, the Safe transaction hash computed from the calldata equals the executed one, and the recovered signers are the Safe's owners.
- Frames reassemble in any order; a changed frame and a bundle with extra fields are refused.
- Transaction types 0, 1, 2 and 4, built and signed by `cast` with a throwaway key: the verifier's signing hash equals the hash of `cast`'s unsigned bytes and recovers the key from `cast`'s signature; for type 4 it recovers who signed each authorization. The check after signing refuses a legacy transaction with any field changed, one without the chain id in its signature, and a transaction of another type.
- The Ledger path for legacy transactions: the device's one-byte signature value gives `cast`'s signed transaction, also for a chain id over four bytes.
- Every listed chain's nodes and Safe service answer with the right chain id (network checks).

Run by script (19 Dec 2026), throwaway keystore, nothing published: a legacy transaction and a set-code transaction staged on Base, signed through `cast`, and read back by the verifier's code with the same hash. Not yet run: a legacy transaction on a Ledger.

The QR window (`npm test`, with a stand-in Trezor and a stand-in opener): written for a run without a terminal into a private folder (0700, file 0600), with a content policy that loads nothing; every frame drawn on it reads back, through the page's QR reader, to the staged bundle; it is gone after signing and after Ctrl-C or the process being stopped while the device waits; a keystore signer without a terminal is refused. Run once by hand (20 Dec 2026): the page rendered in headless Chrome with its style and script allowed by the policy, and a screenshot read back with the same QR reader. Not yet scanned from a screen by a phone, and not yet run with a real device.

`COUNTERSIGN_HOME=… node test/e2e.mjs`: every staged bundle goes to QR pixels, is read back with the page's QR reader, and the verifier must reach the same hash and code as the CLI, which uses different software.

Tested once by hand (27 Nov 2026): phone camera scan, signing on a Ledger Stax and publishing, for an ERC-20 approve on Ethereum. The Stax showed no hash for that transaction, only the sender and the maximum fee (Ethereum app before 1.24.0 left the hash out of token calls).

Tested once by hand (30 Nov 2026): a USDT transfer signed over the direct Ledger path on a Stax with Ethereum app 1.24.0, not published. The device showed the recipient, the amount and the transaction hash, and the hash equalled the one on the phone; the signed result equalled the staged transaction. A transfer of GEN, which Ledger does not list, was signed the same way with blind signing off: the device showed no token or amount, and a transaction hash equal to the phone's.

The verifier page has been used from an iPhone home-screen icon for several days of scanning (Nov 2026) and kept working. Not checked on purpose there: the notice for a changed page, and what happens after the browser data is wiped.

Tested once by hand (1 Dec 2026), Stax, Ethereum app 1.24.0: a Safe deployment (a factory call the device cannot decode) signed over the direct path and published on the GenLayer chain; and a Safe owner signature, signed as a typed message through `cast`, where the device showed a domain hash and a message hash equal to the phone's, and the tool kept the signature only after checking it came from the owner. A signature from the wrong Ledger was refused.

Signer support: Ledger by hand, keystore file by a scripted run; cloud keys and `--interactive` are passed through to `cast` and have not been run. Trezor through `trezorctl`: signed transactions and a Safe off-chain signature on a Safe 7 with `trezorctl` directly (6 and 10 Nov 2026, outside `csign`); the `csign` route is covered by tests with a stand-in `trezorctl` (commands, answers, refusals, fallback to `cast`) for transactions (EIP-1559 and legacy), Safe owner signatures, typed data, Safe messages and messages, and the refusals of a set-code transaction and of message bytes that are not text; it has not been run on a device yet.

Run by hand (11 and 14 Dec 2026): Safe owner signatures posted to Safe's service with `csign publish` on Ethereum, Base and the GenLayer chain. Since then `csign sign` posts the signature in the same flow; that joined flow has not been run yet.

Typed data (`npm test`): the EIP-712 example, a message with nested lists and structs, and a Safe delegate registration hash the same in the CLI, the verifier, viem and `cast` (through a throwaway key made for the run); malformed files and bundles are refused by both sides; `csign stage typed-data` and `csign sign` run end to end with a throwaway keystore. Not yet signed on a hardware wallet.

Messages and Safe messages (`npm test`): EIP-191 hashes agree in the CLI, the verifier and viem, including text that starts with `0x` and bytes that are not text, and `csign sign` signs exactly the staged bytes (throwaway keystore). The Safe message hash equals what two real Safes (1.3.0 and 1.5.0 on Ethereum) return from `getMessageHash`. The requests to Safe's service are built and checked in the tests, never sent; posting has not been run. Permits are recognised from fixed examples, not yet from a real dapp's request.

Safe's API key (`npm test`, with a stand-in Safe service on this machine and a stand-in `curl` that records its arguments): without `SAFE_API_KEY` no request carries an Authorization header; with it, the reads and posts of `csign publish` (transaction and Safe message) and of `csign stage safe-exec` (the `--safe-service` chain check and the transaction read) all carry it, the key is in no `curl` argument, no output and no record; a `--safe-service` host not named in `SAFE_API_KEY_HOSTS` does not get it; an HTTP 429 gives the message about the key in each case. Not yet sent to Safe's own service with a real key.

Not yet tested: `csign stage safe-exec` on a chain Safe's service does not cover.

## Limits

- The verifier's function names come from a small built-in list, the contract's verified source on Sourcify, or a public signature database. Each decode says which. A wrong name cannot change the hash.
- For token transfers and approvals the phone reads the token's symbol and decimals from the token contract, so the amount shows in whole tokens. That name is the contract's own claim. Separately the page says where the address stands: known to the page (a short built-in list: USDT, USDC, wrapped native coin and GEN, checked against the chain by the tests), on CoinGecko's public token list for that chain (fetched by the phone, kept a day), the same symbol listed at a different address (shown in red with that address), or not listed. A listing says the address is the token people usually mean by that symbol; it says nothing about the transaction.
- Transactions of type 2 (EIP-1559) by default; `--legacy` stages type 0 (EIP-155). The phone also reads type 1 (access list) and type 4 (set code, EIP-7702) from any program that sends them. Blob transactions are not handled.
- Set-code (EIP-7702) transactions: `--auth` stages one carrying authorizations signed beforehand (`cast wallet sign-auth`). Ledger's Ethereum app leaves EIP-7702 out of its standard build (1.24.0), so a Ledger cannot sign one or the authorizations in it, and `trezorctl` signs an authorization but not the transaction; `csign` stops if either is asked to. Another signer can, and the phone then reads it but checks nothing against the computer. The phone shows every authorization: the account that signed it, recovered on the phone, and the contract whose code that account will run.
- Not reviewed by anyone outside. A verifier with a bug gives false confidence.

## Reporting a problem

If you find a way to make the phone show something other than what gets signed, or any other security problem, report it privately: on this repository's Security tab, choose "Report a vulnerability". Please do not open a public issue for it.

## Licence

MIT. See `LICENSE`.
