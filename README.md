# szl-quant-witness — the second observer

**Cross-witness gossip for the [szl-quant](https://github.com/szl-holdings/szl-quant) ledger (generation 5).** Advisory research estate, paper-only, not financial advice.

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

Every szl-quant witness receipt states the same residual limit: *one observer, no cross-witness gossip*. This repo is the answer — an independent scheduled vantage point that:

1. clones the public `ledger` branch and **re-verifies the newest head binding itself** (chain-file sha256),
2. verifies the checkpoint the engine captured, under its own pinned Rekor key,
3. fetches Rekor's **live** checkpoint as *this observer* sees it, verifies the signed note,
4. **replays the RFC 6962 consistency proof offline before signing** — proving (or refusing to pretend) that the engine's anchored history is a prefix of the tree this observer sees,
5. publishes a DSSE-signed observation (`observations/obs_*.observation.json`, ed25519, key `keys/observer_pubkey.json`).

A split view — Rekor showing this observer a different history than it showed the engine — becomes **signed evidence** with an alarming verdict (`SPLIT_VIEW`, `LOG_REGRESSED`, `LEDGER_BINDING_MISMATCH`) and a red workflow run, not an invisible possibility.

## Scope and data boundary

The repository provides cross-witness gossip for the szl-quant ledger (generation 5). The estate is advisory research, paper-only, and not financial advice. Observations are REPORTED network reads of a public git remote and the Rekor API at observation time. Whether the repository is non-clinical is UNKNOWN; patient-data and PHI handling are also unstated.

## Honesty labels & limits

Observations are **REPORTED**: network reads of a public git remote and the Rekor API at observation time; every checkable claim (note signatures, consistency proof) is replayed offline *before* signing. Stated plainly: both repos live in one GitHub org under one maintainer — this adds a second vantage point, schedule, and key, **not** a second operator. The Rekor pin is shared with the observed repo; a wrong pin blinds both observers but cannot forge Rekor's signatures.

## Maturity & horizon

The November 30, 2026 snapshot contains **544 observations** recorded from July 16 at 20:33 UTC through November 30 at 20:17 UTC. Every index row matched a distinct envelope. The repository’s Python verifier accepted all 544 observer signatures, verified the Rekor checkpoint notes and replayed all 544 recorded verdicts as `PREFIX_OK`. [Observation index at the measured commit](https://github.com/szl-holdings/szl-quant-witness/blob/c7ec1b80665f3ee08cff39ca7cf9e6e538e4eefa/OBSERVATIONS.md) · [Verifier at the measured revision](https://github.com/szl-holdings/szl-quant-witness/blob/8eed372faf84e8676b07f7829ed6024f86ac78dd/verify_observation.py)

| UTC month | Verified observations |
| --- | ---: |
| July 16–31 | 62 |
| August | 118 |
| September | 120 |
| October | 125 |
| November 1–30 | 119 |

The schedule requests one observation every six hours. The longest interval between published observations in this snapshot was **14 hours 33 minutes**, from August 27 at 23:46 UTC to August 28 at 14:19 UTC. The index measures what was recorded. Actions history is needed to determine why any interval occurred or whether a manual run contributed. [Observation workflow and run history](https://github.com/szl-holdings/szl-quant-witness/actions/workflows/observe.yml)

A verified `PREFIX_OK` records agreement between the two tree views for that observation. The engine and observer share one operator and a Rekor key pin. The evidence supports single-operator corroboration at the recorded times. Trading performance, continuous uptime and independent third-party operation each require separate evidence.

## Verify an observation

Each observation is a standard DSSE envelope over an in-toto Statement. Independent verification (including cross-checking observations against the engine's own witness receipts) ships in szl-quant's `verify/verify.mjs` — see that repo's README. Quick standalone signature check:

## What this is NOT

- It is not a second operator. Both repositories are in one GitHub org under one maintainer; the repository adds a second vantage point, schedule, and key.
- It does not have a separate Rekor pin. The pin is shared with the observed repository, so a wrong pin blinds both observers, although it cannot forge Rekor's signatures.
- A verified PREFIX_OK is not evidence beyond agreement between the two tree views for that observation. The evidence supports single-operator corroboration at the recorded times.
- It is not evidence of trading performance, continuous uptime, or independent third-party operation. Each requires separate evidence.
- The observation index does not explain scheduling intervals or manual contributions. Actions history is needed to determine why an interval occurred or whether a manual run contributed.

```bash
node --input-type=module -e "
import { verifyEnvelope } from './vendor/szl-quant/dsse.mjs';
import { loadPublicKeyFromSpkiBase64 } from './vendor/szl-quant/keys.mjs';
import { readFileSync } from 'node:fs';
const pin = JSON.parse(readFileSync('keys/observer_pubkey.json', 'utf8'));
const env = JSON.parse(readFileSync(process.argv[1], 'utf8'));
const r = verifyEnvelope(env, loadPublicKeyFromSpkiBase64(pin.publicKeySpkiBase64));
console.log(r.ok ? 'OK ' + r.payload.predicate.summary.verdict : 'FAIL ' + r.reason);
" observations/obs_0013_*.observation.json
```

The same check in Python, against the pinned observer key (stricter on malformed input; it verifies only and never signs). Both Python verifiers reject duplicate JSON keys, `NaN`/`Infinity` constants, and floating-point overflow in input envelopes, decoded signed payloads, and public-key pins. By default it also replays each observation's log evidence against `keys/rekor_pubkey.pem`: the live checkpoint's signed note must verify and match the signed fields, and the RFC 6962 consistency proof must replay to the recorded verdict. `--no-replay` limits it to the signature check:

```bash
python -m pip install --require-hashes --no-deps -r requirements-verify.txt
python verify_observation.py observations/obs_0013_*.observation.json
```

The engine's own witness receipts (szl-quant's `ledger` branch, `witness/`) verify the same way against `keys/engine_pubkey.json`; the envelope's embedded key is never trusted. By default `verify_witness.py` also replays each receipt's Rekor anchor against `keys/rekor_pubkey.pem`: the entry must be the engine's rekord entry for this chain head, the SET must verify, and the RFC 6962 inclusion proof must land on the signed checkpoint. It prints `INCLUSION`, or `SET_ONLY` for the generation-1 receipt that has no proof; `--no-replay` limits it to the signature check:

```bash
python verify_witness.py witness/witness_0425_*.receipt.json
```

## Repo map

| path | what |
|---|---|
| `observe.mjs` | the observer — clone, re-verify, live checkpoint, consistency replay, sign |
| `observations` branch | signed gossip observations + `OBSERVATIONS.md` index (append-only data branch — same convention as szl-quant's `ledger` branch; `main` is code, PR-gated) |
| `keys/observer_pubkey.json` | observer's public key (private key lives ONLY in this repo's Actions secret) |
| `keys/rekor_pubkey.pem` | pinned Rekor public key (same pin as szl-quant — stated limit) |
| `vendor/szl-quant/` | pinned primitives from the engine repo (`VENDOR.md` has the commit + hashes) |
| `verify_observation.py` | Python verifier for published observations (DSSE, ed25519, pinned observer key) that also replays the log evidence (Rekor checkpoint note, RFC 6962 consistency, recorded verdict); tested against the vendored JS on the same inputs |
| `verify_witness.py` | Python twin of `engine-witness.mjs` plus the inclusion path of `vendor/szl-quant/witness.mjs`: verifies engine witness receipts under the pinned engine key and replays their Rekor anchor (entry binding, SET, RFC 6962 inclusion); tested against the vendored JS on the same inputs |
| `requirements-verify.txt` | hash-pinned Python dependencies for the verifier (`cryptography` and its build chain) |
| `.github/workflows/observe.yml` | every 6h, offset from the engine's schedule; SHA-pinned actions; a failing/alarming verdict turns the run red (non-zero exit); a read-only `verify-python` job then re-checks the observation just published with `verify_observation.py` (signature and log-evidence replay), and a refusal also turns the run red |
| `.github/workflows/ci.yml` | on every push/PR to `main`: syntax-checks `observe.mjs`, confirms the vendored primitives still match their `VENDOR.md` sha256 pins, and runs the Python verifier's tests against the vendored JS — catches a broken or silently-drifted commit before the next scheduled run hits it |

<sub>SZL Holdings · [a-11-oy.com](https://a-11-oy.com) · Doctrine v11 · REPORTED observations, replayed offline before signing · Apache-2.0 · **paper-only estate, not financial advice**</sub>

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.

## License

Apache-2.0 — see [LICENSE](LICENSE).
