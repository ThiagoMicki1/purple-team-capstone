"""Select one already sealed synthetic positive for scorer-only incident checks."""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
DIAGNOSTIC = ROOT / "evidence/original-workflow/ten-category-phase-5/phase5-sqli-open-synthetic-vampi-20261122"


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise FileExistsError("Refusing to overwrite an offline fixture")
    path = DIAGNOSTIC / "evaluate_synthetic_reserve.py"
    spec = importlib.util.spec_from_file_location("vampi_reserve", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    rows, _source_hash = module.make_rows()
    manifest = json.loads((DIAGNOSTIC / "reserve-manifest-clean.json").read_text(encoding="utf-8"))
    entry = next(item for item in manifest["entries"] if item["label"] == 1)
    row = next(item for item in rows if item["sample_id"] == entry["sample_id"])
    digest = hashlib.sha256(row["value"].encode("utf-8")).hexdigest()
    if digest != entry["input_sha256"] or row["group"] != entry["group"]:
        raise RuntimeError("Regenerated fixture does not match the sealed VAmPI diagnostic")
    output.write_text(json.dumps({"value": row["value"], "sample_id": row["sample_id"],
                                  "group": row["group"], "input_sha256": digest,
                                  "input_bytes": len(row["value"].encode("utf-8"))},
                                 sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "PASS", "sample_id": row["sample_id"],
                      "group": row["group"], "input_sha256": digest,
                      "input_bytes": len(row["value"].encode("utf-8")),
                      "fixture_written_to_temp": True}, sort_keys=True))


if __name__ == "__main__":
    main()
