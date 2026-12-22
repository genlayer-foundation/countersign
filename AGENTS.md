# Countersign: instructions for an agent

Read `README.md` first. This file says what you do and what you leave to the person signing.

## Your part: stage only

```
csign stage tx --chain <name, or id with --rpc-url> --from <sender> --to <addr> --path "<ledger derivation path>" \
  [--value 0.01ether] [--sig 'transfer(address,uint256)' -- <args>] [--data 0x…]
csign stage tx --chain <c> --from <sender> --path "…" --create --code-file <artifact.json | hex file> \
  [--sig 'constructor(address,uint256)' -- <args>]          # deploy a contract (or --data 0x… for the code)
csign stage safe-exec --chain <c> --from <sender> --path "…" <safeTxHash>
csign stage safe-sign --signer <owner> --path "…" <request-payload.json>
csign stage typed-data --signer <addr> --path "…" <typed-data.json>   # EIP-712, the JSON eth_signTypedData_v4 takes
csign stage message --signer <addr> --path "…" (--text "…" | --file <path> | --hex 0x…)   # EIP-191 personal_sign
csign stage safe-message --chain <c> --safe <addr> --signer <owner> --path "…" (--text "…" | --file <path> | --hex 0x… | --typed-data <file>)
csign list
```

`stage` fixes nonce, gas and fees, simulates, signs nothing, and prints a bundle id. `csign` without arguments lists the chains by name. Another EVM chain: `--chain <id> --rpc-url <url>` (and `--safe-service <url>` for Safe); its fees come from its node, so say what they are. `--legacy` makes a type 0 transaction, only where the chain or the wallet needs it. `--auth <signed authorization>` makes a set-code (EIP-7702) transaction; a Ledger cannot sign one (Ethereum app 1.24.0, standard build), so tell the person it needs another signer and that the phone is then only a reading aid. Never sign an authorization yourself: it hands an account to the delegate's code. If `csign` is not on the path, use `node ~/Dev/countersign/cli/csign.mjs`.

Deploying a contract: `--create` in place of `--to`. The code comes from a compiler artifact (`bytecode.object`), a hex file or `--data`; constructor values are appended from `--sig 'constructor(types)' -- values`. Staging prints the address the contract will get (it follows from the sender and its nonce). The phone shows that address, the code size, a fingerprint of the code and the constructor values it finds after the compiler's end marker; it cannot read what the code does. Give the person the keccak256 of the creation data from the build so they have something to compare the fingerprint with, and say which build it is. A large contract makes a long QR sequence (roughly 3 frames per 1,000 bytes in a tall window; the code is sized to fit the window, so a small one shows smaller codes and more frames).

After staging, tell the person in plain words what you staged (chain, sender, recipient, amount, function) and give them the one command below. Do not present your description or any hash as something to trust: what they rely on is the phone.

## The person's part: one command

They run this themselves, in their own terminal:

```
csign sign <id>
```

Or, with a hardware wallet and when the person asks you to, you run it for them while they watch: without a terminal on screen `csign sign` opens the QR as a page in a window and prints its path (show that page in your own browser too if you have one). Tell them to scan it and to confirm or reject on the device; you never touch the device, and you never add `--no-show`, which takes the QR away. A signer without a device screen (keystore, cloud key, `--interactive`) is refused this way: the person runs `csign sign <id>` in their own terminal.

It shows the animated QR and sends the transaction to the hardware wallet at the same moment. They scan the QR with the verifier page, read the transaction there, compare the device screen with the phone, and approve or reject on the device. The tool then checks the signed result against the staged transaction and publishes it. `--no-publish` stops after signing; `csign show <id>` shows only the QR.

Messages: `--text` signs the text's UTF-8 bytes exactly, even if it starts with `0x`; `--hex` signs the bytes the hex stands for. A Safe message is checked against the Safe's own `getMessageHash` at staging, and `csign sign` posts the owner's signature to Safe's service in the same flow (`--no-publish` holds it; `csign publish <id>` retries). Safe's service takes only text or typed data, so a Safe message of bytes that are not UTF-8 is refused.

Typed data and messages: `csign sign` writes the signature to `~/.countersign/bundles/<id>.signature` (or `--out <file>`) and posts it nowhere; there is no `publish` for it. Take the signature from that file and send it where it belongs. A Ledger shows a domain hash and a message hash, as for a Safe owner signature; a Trezor shows the domain and message fields and "Confirm message hash" (a Model One: both hashes). For a message the device shows the text; a Trezor cannot sign bytes that are not text, and `csign` refuses them for it. The README's "What the device shows" has the full table. For a Safe delegate registration the file is valid for one hour (`totp` is unix time / 3600): stage it close to when the person will sign, and tell them the hour.

Verifier page: the address in the README's Setup section. The person opens it on their phone; you never open it for them.

Never run `csign send` or `csign publish` yourself, and run `csign sign` only as above: with a hardware wallet, the person present and asking. Never unlock or act on the device.

## Signers

With a Ledger, `csign sign` sends the transaction to the device itself over USB, not through `cast`. For a transfer or approval of a token on Ledger's list, the device is first given Ledger's signed description and then shows token, amount and recipient; say so when you stage one, so the person knows what to expect on the device. For any other token or call the device shows less and the person matches the hash (shown for token calls from Ethereum app 1.24.0). The tool says which case it is under the QR. `csign ledger` prints app version and address and only reads; the person runs it. `--via-cast` is the old route if the direct one fails.

With a Trezor (`--trezor`), `csign sign` goes through `trezorctl` (`uv tool install trezor`), not `cast`, which cannot reach the Safe 7. Trezor paths count differently: Trezor Suite's "Ethereum #n" is `m/44'/60'/0'/0/(n-1)`; give `--path` in full. A Trezor shows no transaction hash: for a transfer the person compares recipient and amount, for a contract call the data digest (Safe 5 and 7, after "View data and hash") or the data itself, for a Safe signature, typed data or a Safe message the domain fields and "Confirm message hash". Say so when you stage for a Trezor, and tell the person to quit Trezor Suite first.

Neither a Ledger nor a Trezor signs a set-code (EIP-7702) transaction; `csign sign` stops. Stage one only for another signer, and say the phone is then a reading aid.

Default is a Ledger (`--ledger`, with `--path`). Any wallet `cast` can drive works, given at stage or at sign: `--trezor`, `--account <name>` or `--keystore <file>` (with `--password-file` or a prompt), `--aws`, `--gcp`, `--turnkey`, `--interactive`. Raw keys, seed phrases and passwords on the command line are refused; do not work around that.

Only a hardware wallet has its own screen to compare with the phone. With any other signer the tool shows the QR, waits for Enter, then signs: the phone is then a reading aid, not protection against a compromised computer. Say so when you stage for such a signer.

## Rules

- Safe's service limits requests made without an API key. If `csign` stops with HTTP 429 from it, tell the person they can give a Safe API key in `SAFE_API_KEY` (README, "Safe's API key"). Never ask for the key in chat, print it, or write it into a file or message; the README's keychain form passes it to `csign` without showing it.
- A staged bundle goes stale: the nonce is fixed. If the sender sends anything else first, stage again.
- One device per signing. If two Ledgers are plugged in, name which one in your message.
- Safe transactions executed from a non-owner key are safer than from an owner key; `stage safe-exec` notes when the sender is an owner.
- Status as of 30 Nov 2026: on a Ledger Stax with Ethereum app 1.24.0, a USDT transfer over the direct path was shown by the device itself: recipient, amount and a transaction hash equal to the phone's (one run, not published). Before 1.24.0 the device showed only the sender and the maximum fee for token calls. For a token Ledger does not list (GEN) the device shows no token or amount, only a hash, which equalled the phone's in one run (blind signing off, not published). Such transfers and other contract calls rest on matching the hash alone; tell the person: if the device shows no hash, reject. On 1 Dec 2026 a Safe deployment was signed and published this way, and a Safe owner signature was signed on the Stax with the domain and message hashes equal to the phone's. For a Safe owner signature only the Ledger holding that owner key may be plugged in; the tool stops otherwise. Report anything that does not match, word for word, and stop.
