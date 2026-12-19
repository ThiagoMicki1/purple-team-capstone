# Phase 2 fresh-data audit and sealed split — 2026-12-03

## Expected exit checks

Confirm that the fresh source is eligible, labels and privacy rules are auditable, both target families meet group-support minima, the seeded split is reproducible and non-overlapping, and the extension test export is sealed before fitting. Keep all row-level material and split membership local. Use only the named train and validation exports for later model development.

## Observed source and audit

- Selected source: SR-BH 2020, Harvard Dataverse DOI `10.7910/DVN/OGOIXX`, released record v1.2, CC0 1.0. The local CSV matched the publisher's 436,437,661-byte size and MD5 `173ec515308bdce5aec19cfd5b792596`; SHA-256 was `9c73c90ce6564ae48b14f7179cd864d037a6a130ef69c68c1626ec5d7ce4a910`.
- The publisher reports 907,814 transactions. The local CSV parser counted 907,815 rows, a one-row metadata discrepancy. The selected raw label counts matched the published analysis: 525,195 benign, 7,482 CMDi and 20,992 path-traversal rows. The discrepancy is retained as a limitation; its cause was not inferred.
- The audit kept method, relative target and body within the recorded UTF-8 bounds. It excluded 1,095 unsupported targets and 2 missing projections. Privacy counters recorded 12,350 credential rows, 1,649 email rows, 9,968 IP-address rows and 26,400 valid-Luhn card-number rows. These are exclusion counters, not additive categories.
- The audit found 515,918 exact duplicate rows and removed 632 conflicting exact inputs. It recorded 25,228 CMDi-label/cue mismatch rows and 28,350 path-label/cue mismatch rows; 40,388 unique inputs with a target-family label/cue disagreement were excluded. The cue rule is a quality screen, not exploit-success ground truth.
- The seeded redacted review covered 30 benign, 30 CMDi and 30 path-traversal examples. All 30 target-family samples in each positive class showed that class's signature cue. Fourteen CMDi samples also showed a path cue, and two path-traversal samples showed a CMDi cue; the strict label-agreement rule was applied to the full corpus. No request text or row identifiers are in project evidence.
- After the privacy and label-agreement screens, 299,413 unique inputs remained. Class counts were: benign 46,715 rows / 32,461 templates; CMDi 1,611 / 1,433; path traversal 10,645 / 8,592; other attack 241,275 / 146,833. Multi-label examples are preserved, so class totals may overlap.

## Grouping and residual-neighbor check

- Grouping used 128 MinHash signatures in 32 bands of four, followed by exact character 5-gram Jaccard verification at 0.85. A mathematically necessary size-ratio rejection skipped pairs that cannot meet that threshold. The final pass checked 192,169,738 unique candidate pairs, formed 108,752 verified unions from 186,042 templates, and produced 77,290 groups. The groups included 889 with CMDi, 3,577 with path traversal and 17,661 with benign examples; class groups can overlap. The largest group contained 8,640 rows.
- A deterministic seeded sample selected 300 templates from each assigned split and checked all 270,000 cross-split sample pairs using exact 5-gram Jaccard. It found zero pairs at or above 0.85. The check used the private local clean database and group assignment only; it printed aggregate counts and did not open the sealed test export or expose sampled values.

## Split, support and seal

The split used seed 1729 and deterministic 70/15/15 group-stratified allocation. The allocator sorts group keys, uses the fixed seed for tie order, and keeps every discovered group intact. The streaming exporter reported zero exact-input, template and group overlap.

| Split | Rows | Benign groups | CMDi groups | Path-traversal groups | Other-attack groups | SHA-256 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Train | 209,582 | 12,346 | 601 | 2,517 | 41,485 | `5c976f1f7dc7ad2441d0fae710afbd9005f183edcfe431ebbd3181a61e17eb9d` |
| Validation | 44,911 | 2,668 | 143 | 535 | 8,844 | `21a7896c1cb67f5857e074458a978f25ec6798abbd798510d39994fbc165ad0f` |
| Public test | 44,920 | 2,647 | 145 | 525 | 8,834 | `78bb3d4cbf43b805fbc3b8a7b76f6afbf070154ba3e1aa18ebafc0fd5311aa4f` |

Train has positive and negative examples for both target families and benign examples. Validation and public test each exceed the protocol minima of 20 independent positive groups per family and 100 benign groups. The named development exports are `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/development/train-inputs.jsonl` and `validation-inputs.jsonl`. The sealed export is `%LOCALAPPDATA%/CapstoneCmdiLfiExtension/sealed-holdout/public-test-inputs.jsonl`; its digest and aggregate support were recorded while writing it. Model development has not opened or used that export.

## Failed attempts and reruns retained

- `phase2-run-03` was not accepted because its privacy projection omitted the IP-address exclusion. Its grouping output was diagnostic only; the audit was rerun under `phase2-run-04` with that exclusion.
- An unfiltered in-memory candidate-pair ledger exceeded 2.1 GiB resident memory and was stopped. A later unfiltered disk-backed attempt grew beyond 2.3 GB without completing and was also stopped. Neither produced accepted grouping evidence.
- The final `phase2-run-04` grouping used the IP-address screen, disk-backed pair deduplication and the exact size-ratio bound, then completed successfully.
- The first residual-neighbor command failed because it attempted to slice the split-parts dictionary. The loop was corrected to use its ordered keys; the rerun passed and reported zero matches. No holdout file was read during either invocation.

## Gate decision

**Phase 2 passed.** Source integrity and license, label agreement, privacy, group support, deterministic split, zero overlap, sampled residual-neighbor result, and sealed-test digest are recorded. No model fitting occurred during this phase. The original Phase 6 evidence and frozen models remain unchanged, and the original staging directory, raw source and holdouts remain untouched. Phase 3 started automatically and is limited to the two named development exports.

The selected file label supports path traversal only; it does not support an LFI classifier claim. The source labels and cue screen do not prove exploit success or a vulnerable product sink. MinHash is a candidate-retrieval method; the exact threshold applies to checked candidates, with the separate 300-template-per-split residual sample recorded above.
