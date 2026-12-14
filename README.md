![HL7v2 enters MLLP, syncs to encrypted storage, then maps to FHIR and travels via SMART. Local acceptance precedes remote delivery.](docs/pipeline.svg)

**Inspect HL7v2 messages locally and route them to FHIR R4 or Da Vinci PAS with Rust.**

[![Rust CI](https://github.com/SativusCrocus/hl7pipe/actions/workflows/ci.yml/badge.svg)](https://github.com/SativusCrocus/hl7pipe/actions/workflows/ci.yml)

[Inspect messages](#browser-workbench) · [Trace delivery](#how-delivery-works) · [Review configuration](fixtures/imaging-center.yaml)

## Product tour · 66 seconds

[![Watch the hl7pipe walkthrough showing an MRI order in the browser workbench](web/tour.jpg)](https://raw.githubusercontent.com/SativusCrocus/hl7pipe/main/web/hl7pipe-tour.mp4)

[Watch or download the MP4](https://raw.githubusercontent.com/SativusCrocus/hl7pipe/main/web/hl7pipe-tour.mp4) · [Local player and transcript](web/tour.html)

Follow a synthetic MRI order from PID to Claim, compare AA and AR, and preview Mirth migration. At **00:41**, the animation follows the separate Rust service from intake to delivery.

## Browser workbench

Open [web/index.html](web/index.html) from a local checkout, or serve the web directory on loopback with Python 3.

```sh
git clone https://github.com/SativusCrocus/hl7pipe.git
cd hl7pipe
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Visit [localhost](http://127.0.0.1:8080). Choose **Prior authorisation** to inspect a Claim, then **Test rejection** to see how MSH-11 changes the acknowledgement. Select a segment to highlight its source, or choose a resource to locate it in the JSON preview. **Mirth migration** converts selected XML settings into draft YAML for review.

The JavaScript preview uses built-in mappings and simulated ACKs. It never starts the Rust listener or sends bundles. Use synthetic messages only. Clipboard copies and downloaded files persist outside the page.

## Run the fixtures

From the repository root with stable Rust and Cargo installed, run these checks without connecting to a clinical endpoint.

```sh
cargo test --locked --all-targets
cargo run --locked -- check --fixtures fixtures
cargo run --locked -- inspect --config fixtures/imaging-center.yaml fixtures/sample_oru_r01.hl7
cargo run --locked -- validate --us-core 6.1.0 --config fixtures/imaging-center.yaml fixtures/sample_oru_r01.hl7
cargo run --locked -- import-mirth fixtures/sample_mirth_channel.xml --out pipeline.yaml
```

The built-in checks cover selected rules. Verify generated resources independently against your target profiles. Review imported filters, credentials and transformer logic before using a migrated channel.

## How delivery works

| Stage | Behaviour |
| --- | --- |
| [MLLP intake](src/mllp.rs) | Read framed messages, check delimiters and apply the configured production gate. |
| [Write-ahead log](src/wal.rs) | Encrypt and sync new records before returning AA. An append failure can return AE. |
| [Mapping](src/compiler.rs) | Apply the [site dialect](fixtures/imaging-center.yaml) and [LOINC crosswalk](fixtures/loinc-crosswalk.csv). [Emit](src/fhir_emit.rs) a transaction or PAS request. |
| [Delivery](src/smart_auth.rs) | Authenticate with SMART and post the bundle. The [worker](src/main.rs) records success or routes permanent failures to the dead-letter queue. |

**AA confirms local acceptance.** A downstream request can still fail. After transient retries are exhausted, pending records can be recovered on restart. Monitor the backlog and reconcile before replay.

## Deployment review

- Isolate MLLP and metrics on trusted interfaces. Replace all fixture URLs and verify TLS, scopes and destination ownership.
- Provision a stable base64-encoded 32-byte key in `HL7PIPE_WAL_KEY_B64` and the signing key in `HL7PIPE_SMART_PRIVATE_KEY_PEM` via your secrets manager. Retain the WAL key for recovery.
- Test rejection, disk limits, replay and dead-letter handling with synthetic data. Restrict log, backup and export access.
- Start a reviewed configuration with `cargo run --locked --release -- run --config /path/to/pipeline.yaml`.

Version 0.1.0 targets US Core 6.1.0 and Da Vinci PAS 2.0.1. Evaluate clinical suitability, security and contractual requirements for each deployment. Keep patient data and secrets out of issues and pull requests.
