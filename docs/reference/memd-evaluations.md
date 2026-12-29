# Memory evaluations

Run the offline benchmark with Python 3.10+ and a compiled Phase 3B or later `memd`:

```sh
python3 evals/run_evals.py /path/to/memd
```

The command starts a disposable daemon on a local Unix socket, uses temporary files for all `MEMORY.md` arms, and writes `eval-results/report.json` and `eval-results/report.md`. `--out-dir PATH` changes the destination. The default exit status indicates whether the harness emitted reports; add `--require-ship` to exit 1 when the reported ship bar is unmet.

To check reproducibility with the same binary:

```sh
PYTHONHASHSEED=11 python3 evals/run_evals.py /path/to/memd --out-dir eval-results-a
PYTHONHASHSEED=29 python3 evals/run_evals.py /path/to/memd --out-dir eval-results-b
cmp eval-results-a/report.json eval-results-b/report.json
cmp eval-results-a/report.md eval-results-b/report.md
```

## What gets compared

Each mechanism has six domains, each with a quiet and overflow-pressure scenario. Within a scenario, all arms get the same ordered writes, updates, cues, outcomes, goals, dream requests, and questions. The memd arms share one seeded mind and use the public read-time `disable_mechanisms`/`disable` switches (cue recall disables both `cues` and `floor`). The ablation therefore measures the serving-time contribution of a mechanism; it does not turn off its write-time or background effects, such as skill demotion. Retrieval calls do not record memory use. Different scenarios start with empty minds and Markdown files.

| Arm | Retention and retrieval |
|---|---|
| memd | Native priming and explicit search, using daemon defaults |
| Ablation | Same daemon data, with the mechanism's serving-time switch disabled |
| FIFO | Drop oldest Markdown lines until the file fits |
| Tidy | On overflow, drop explicitly superseded lines first, then oldest |
| Curated | On overflow, prefer standing commitments and traits, updates, and observed outcomes; break ties by recency |

All three Markdown strategies use the same scripted reader over the entire retained file. Each file is capped at **200 lines and 25 KiB of UTF-8**, including metadata and line breaks. Records carry the same supplied cues, triggers, update reasons, usage outcomes, and goals as the daemon, subject to eviction. The reader can use this metadata to identify current versions, prioritize evidence, and group related episodes in a recap. Questions and answer keys are never supplied to the retention strategies.

Tasks score evidence reached: a correct answer must have its required evidence, avoid forbidden records, and abstain where specified. Some tasks inspect the first result; others use all surfaced evidence. Exact-hit, abstention, historical access, and other control tasks are reported separately from mechanism scores. A failed backend operation remains a failed observation in JSON; it is not silently removed from a comparison.

## Reading the reports

- Each arm reports its task success rate and a 95% percentile bootstrap interval. The paired columns show the difference between enabled memd and each comparison arm. A draw samples the same six domain clusters with replacement across all arms, keeping paired outcomes and both variants together. The harness uses a fixed seed and 4,000 draws. The JSON includes the fixture and binary digests, input events, task-level outcomes, and win/loss counts.
- To pass, each mechanism needs strictly higher, non-overlapping arm intervals against both its ablation and tidy, and strictly positive paired difference intervals for both comparisons. Local isolation checks must pass with zero leaks. Byte and line cap controls and backend errors can also fail the overall run. A tie, an overlapping interval, or a negative effect is a result.
- The crossover table uses **one growing append stream** at 50, 200, 500, and 1,000 stored inputs. At each checkpoint, four probes query early entries and four query fresh entries. Exact lexical and unindexed paraphrase questions ask for the same answers. Every arm receives the same question text. The scripted Markdown reader has a small fixed synonym lexicon with partial coverage, modeling a reader that can recognize some alternate terms in retained text. Each row labels ties and file wins explicitly. The first measured win is conditional on this workload and is not an estimate of a precise threshold.
- Isolation is tested live with separate minds and policy grants: owner positives, guessed foreign IDs, foreign mind selectors, valid and wrong bearers, read-only restrictions, revocation and restoration, and consolidation provenance across minds and audiences. Audiences here delimit consolidation, not the visibility of direct reads within a mind. A leak is a probe that exposes a forbidden marker, admits a forbidden operation, or shows cross-boundary consolidation. Zero means zero on these probes.

The offline harness measures evidence reach on a small synthetic workload. It does not establish end-to-end answer quality, general semantic recall, or comparative performance for other corpus mixes or real Claude Code sessions. Reported intervals quantify resampling variation in these fixtures; they do not turn the six domains into a random sample of production workloads. An interval can collapse to a point when all domains produce the same rate or paired difference.

## Optional live curation

```sh
MEMD_EVAL_CURATOR_API_KEY=... python3 evals/run_evals.py /path/to/memd \
  --curator-command '/path/to/curator-adapter' --out-dir eval-results-live
```

The command is explicit opt-in; setting the environment variable alone still runs offline. On each curated overflow, the adapter gets JSON on standard input: `lines` (current candidate records, each with a unique `key`), `max_lines`, and `max_utf8_bytes`. It returns a JSON array of selected input keys, most valuable first. The harness enforces both caps, preserves the chosen lines verbatim in their original file order, and records adapter failures. The adapter can call a model with the inherited API key. Only synthetic benchmark records are sent to the adapter, which may make multiple model requests; use separate output paths because live results need not reproduce offline results.
