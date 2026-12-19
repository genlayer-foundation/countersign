# The Countersign format

Draft, version 1. It may still change; the version number in every message is there so that it can.

Countersign is a small agreement between three roles, and the `csign` command and the verifier page in this repository are one implementation of each side. Any program can take either role.

- **Emitter.** The program that prepares a transaction and asks a hardware wallet to sign it. It shows the transaction as QR codes. `csign` is one; a wallet manager, a Safe front end or a deployment script could be another.
- **Verifier.** A program on a second device that reads the QR codes, works out the hash itself and shows what the transaction does. The page under `/verify/` is one.
- **Signer.** The hardware wallet. It signs the bytes the emitter sends it and shows their hash on its own screen.

The person compares the verifier's hash with the signer's. Nothing else connects the two.

## What crosses: a bundle

A bundle is a JSON object holding the fields that determine the hash, and nothing else. A verifier must refuse a bundle with any field it does not know, so that no label, description or note from the emitter can reach the person through the verifier.

Numbers are decimal strings without leading zeros. Byte strings are `0x` followed by an even number of hex digits. Addresses are `0x` and 40 hex digits.

### `kind: "tx"`: a transaction

| Field | Meaning |
|---|---|
| `v` | `1` |
| `kind` | `"tx"` |
| `chainId` | chain id, a positive integer (a JSON number) |
| `from` | the sending address. Not part of the hash; shown so the person can check it |
| `to` | the recipient, or `null` for a contract creation |
| `value` | amount in wei |
| `data` | call data, or for a creation the code to deploy (must not be empty then) |
| `nonce`, `gasLimit` | as in the transaction |
| `type` | the transaction type, a JSON number: `0`, `1`, `2` or `4`. Left out, the type is 2 |
| `maxFeePerGas`, `maxPriorityFeePerGas` | types 2 and 4 only |
| `gasPrice` | types 0 and 1 only |
| `accessList` | an array of objects with exactly `address` and `storageKeys` (32-byte values). Required for type 1, optional for 2 and 4, absent for 0 |
| `authorizationList` | type 4 only, at least one: objects with exactly `chainId`, `address`, `nonce` (decimal strings, the address as usual), `yParity` (`0` or `1`, a JSON number), `r`, `s` (32 bytes each) |

A field that does not belong to the type is refused. The hash to show is the signing hash, with `to` empty for a creation and `[]` for a missing access list:

| Type | Signing hash |
|---|---|
| 2 (EIP-1559) | `keccak256(0x02 \|\| rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList]))` |
| 0 (legacy, EIP-155) | `keccak256(rlp([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]))` |
| 1 (EIP-2930) | `keccak256(0x01 \|\| rlp([chainId, nonce, gasPrice, gasLimit, to, value, data, accessList]))` |
| 4 (EIP-7702) | `keccak256(0x04 \|\| rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data, accessList, authorizationList]))`, each authorization as `[chainId, address, nonce, yParity, r, s]` |

A legacy transaction is always EIP-155: the chain id is part of its signature, so it cannot be replayed on another chain.

A set-code transaction (type 4) makes each account that signed an authorization run the code at the authorization's `address`. The verifier recovers that account from `keccak256(0x05 || rlp([chainId, address, nonce]))` and the signature, shows it with the delegate, and says plainly that the delegate's code can move everything the account holds. It also says when the chain will skip an authorization (another chain, a signature that does not recover, the sender's own authorization with the wrong nonce) and when an authorization is valid on every chain (`chainId` 0). A type 4 transaction cannot create a contract.

An emitter writes `type` only for types other than 2, so a bundle for an ordinary transaction reads as before and verifiers written before types were added still accept it. Those verifiers refuse the other types, as they refuse any field they do not know.

A Safe execution is an ordinary `tx` bundle whose `to` is the Safe and whose `data` is the `execTransaction` call. A verifier that recognises the call should unpack it, compute the Safe transaction hash from its arguments and recover the signers.

### `kind: "safe-sign"`: a Safe owner's signature

| Field | Meaning |
|---|---|
| `v` | `1` |
| `kind` | `"safe-sign"` |
| `chainId` | chain id |
| `safe` | the Safe's address |
| `signer` | the owner who is asked to sign |
| `safeTx` | an object with exactly: `to`, `value`, `data`, `operation` (`0` or `1`, a JSON number), `safeTxGas`, `baseGas`, `gasPrice`, `gasToken`, `refundReceiver`, `nonce` |

The verifier shows three hashes, computed as EIP-712 defines them for the Safe's `SafeTx` type with the domain `EIP712Domain(uint256 chainId,address verifyingContract)`: the domain hash, the message hash, and the Safe transaction hash `keccak256(0x1901 || domainHash || messageHash)`. Hardware wallets show the first two, or the third.

## How it crosses: frames

1. Serialise the bundle as JSON in UTF-8.
2. Compress it with raw DEFLATE (no zlib or gzip header).
3. Encode the result as base64url without padding. This text is the payload.
4. The transfer id is the first 8 hex digits of the SHA-256 of the payload text.
5. Cut the payload into chunks and send each as one QR code holding the text

```
CS1:<id>:<index>:<count>:<chunk>
```

`index` counts from 1. `count` is at most 2000. The emitter shows the frames in a loop; the verifier accepts them in any order, ignores repeats, and when it has all of them checks that the joined payload hashes to the id. A frame with a different id starts a new transfer.

Chunk size and timing are the emitter's choice. `csign` uses 360 characters per frame, the lowest QR error-correction level and 220 ms per frame. The same frames can be pasted as text, one per line, where there is no camera.

## The confirmation code

Optional. Six digits derived from the hash, which the verifier shows and an emitter may ask the person to type back before it signs with a key that has no screen of its own:

```
uint32_big_endian(first 4 bytes of keccak256("countersign-code:" || hash)) mod 1000000, padded to 6 digits
```

For a `tx` bundle the hash is the signing hash; for `safe-sign` it is the Safe transaction hash. The code shows that the verifier was used. It protects nothing by itself.

## What an emitter owes

- Fix every field before showing the bundle: the nonce, the gas limit and the fees are part of the hash.
- Send the signer exactly the transaction in the bundle, and keep the signed result only if it equals the bundle field by field.
- Put nothing in the bundle that is not listed above.

## What a verifier owes

- Compute the hash with code that shares nothing with the emitter.
- Refuse unknown fields, unknown kinds and unknown versions.
- Show every address in full, and show the hash in a form that is easy to compare by eye.
- Say where each function or token name came from. A name can be wrong; the hash cannot.

## An example

```json
{
  "v": 1,
  "kind": "tx",
  "chainId": 8453,
  "from": "0xde709f2102306220921060314715629080e2fb77",
  "to": "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
  "value": "0",
  "data": "0xf2fde38b00000000000000000000000052908400098527886e0f7030069857d2e4169ee7",
  "nonce": "7",
  "gasLimit": "60000",
  "maxFeePerGas": "50000000",
  "maxPriorityFeePerGas": "1000000"
}
```

As one frame:

```
CS1:a648ad3e:1:1:dY67TgMxFET_5dYuxu9HB9oYRaLILzixDVbYXWmziRYh_h05pKBhqivNnJn7RTcKnNG5TZkCrRsxOr2nNu0zBae0ZFSXeaRA2HKx8FVwCAkjBLzgMJBcWa6N8HAooh6tJUbrfCec4XYnFZ7lAB6fdOQ8Spio4BEHjZ2QDhYDMbqlj2vpEDHKaU13voqai3RH_CPdVxUA77SwzpmCaiEB4522WRTFjS-lfzTN06n39_stXV7b2FYKZHoNMRrTFks5lOUlXSiQfgz8OoelzUtbP_8m-CPw_QM
```

Signing hash: `0x40defafb76a02fa1cb679e5bbf3dfb2313fa31827830479b39839e0f6cf39964`. Confirmation code: `621649`.

## Not covered yet

Blob transactions (type 3); typed messages other than a Safe's `SafeTx`; plain message signing; chains that are not EVM.

## Related work

ERC-4527 and the Uniform Resources encoding it builds on carry a signing request by QR code to an air-gapped wallet that then signs it: the device that scans is the signer. Here the device that scans only reads. The signer is a separate hardware wallet that gets the transaction by its usual route, and the QR code exists to give the person a second, independent reading of the same bytes. The two could share an encoding, and reading ERC-4527 requests in the verifier is an open question for a later version.
