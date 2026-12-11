# Keep two public dataset backups

Use WAMM DS-Augmented-v2 as the primary public-data candidate after checking its provenance, license, labels, duplicates, and class balance. Keep the 2026 Multi-Class Web Attack Dataset and HttpParamsDataset as two free backup candidates; do not merge them automatically. Continue to generate safe target-app traffic for the final app-specific holdout and use exploit/fix tests as independent ground truth.

The backups preserve options if the primary dataset's quality, imbalance, or format does not fit the experiment. HttpParamsDataset contains parameter values rather than complete requests, so it may only support payload-level comparisons. Do not use CSIC 2010 without a separate privacy and label review because its catalog record says the dataset is not anonymized and describes binary normal/anomalous labels.
