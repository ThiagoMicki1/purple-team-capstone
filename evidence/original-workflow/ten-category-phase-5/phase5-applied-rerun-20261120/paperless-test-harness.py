import sys
import types
from pathlib import Path
import pytest

source = Path(r"C:\p5s20261120\paperless\src")
test_root = Path(r"C:\p5s20261120\paperless-test-harness")
sys.path.insert(0, str(source))

def package(name, path):
    module = types.ModuleType(name)
    module.__package__ = name
    module.__path__ = [str(path)]
    sys.modules[name] = module

package("documents", source / "documents")
package("paperless", source / "paperless")
package("paperless.parsers", source / "paperless" / "parsers")
registry = types.ModuleType("paperless.parsers.registry")
registry.get_parser_registry = lambda: None
sys.modules[registry.__name__] = registry

import documents.parsers
raise SystemExit(pytest.main([
    "-q",
    str(test_root / "test_phase5_pdftoppm_argv.py"),
    f"--confcutdir={test_root}",
]))
