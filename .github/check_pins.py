"""Check external dependencies declared by Wind's workflows."""

import re
from pathlib import Path

root = Path(__file__).resolve().parent
uses = re.compile(r"""^\s*(?:-\s*)?['"]?uses['"]?\s*:\s*['"]?([^'"\s#]*)""")
errors = []
for workflow in sorted((root / "workflows").glob("*.y*ml")):
    for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), 1):
        match = uses.match(line)
        if not match:
            continue
        ref = match[1]
        if not ref.startswith("./") and not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref):
            errors.append(f"{workflow.name}:{number} requires an immutable uses reference")

for number, line in enumerate((root / "Dockerfile").read_text(encoding="utf-8").splitlines(), 1):
    if re.match(r"^\s*FROM\s", line, re.I) and not re.fullmatch(
        r"\s*FROM\s+alpine:\d+\.\d+\.\d+@sha256:[a-f0-9]{64}\s*", line, re.I
    ):
        errors.append(f"Dockerfile:{number} requires a versioned Alpine index digest")

if errors:
    raise SystemExit("\n".join(errors))
