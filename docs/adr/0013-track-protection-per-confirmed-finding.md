# Track protection per confirmed finding

Track retest and protection state independently for each confirmed vulnerability, including its attack family and affected route or input. Keep the gate for each unresolved finding. After that finding passes safe retesting with blocking disabled, switch its protection to IDS mode; other findings keep their own state.

This avoids removing protection for a remaining issue just because another issue of the same or a different family was fixed. The shared detector can still classify attack traffic by family, while the lifecycle records which confirmed application issues have been resolved.
