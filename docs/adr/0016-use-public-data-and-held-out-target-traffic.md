# Use public data and held-out target traffic

Use openly licensed public HTTP request datasets plus controlled traffic generated in the isolated Juice Shop and project-owned fixtures. Compare detector approaches on the same training and validation data. Keep the final target-app evaluation examples out of model training, and group related payload variants by template or source when splitting so near-copies do not leak across splits.

Use the safe exploit and fix-verification tests as independent ground truth for whether a vulnerability is present and remediated. Public labels support model training and request classification; they do not replace application-level proof. The plan uses released data and project-generated traffic without requiring paid services.
