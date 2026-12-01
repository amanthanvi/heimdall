"""Validate CycloneDX SBOMs against local schemas only (no network)."""
import json, sys, pathlib
import jsonschema
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

schema_dir = pathlib.Path(sys.argv[1])
store = {}
for p in sorted(schema_dir.glob("*.schema.json")):
    s = json.loads(p.read_text())
    r = Resource.from_contents(s)
    store[s["$id"]] = r
    store[p.name] = r

def retrieve(uri):
    # local only: any unknown URI fails closed
    raise NoSuchResource(ref=uri)

registry = Registry(retrieve=retrieve).with_resources(store.items())
root = json.loads((schema_dir / "bom-1.5.schema.json").read_text())
cls = jsonschema.validators.validator_for(root)
cls.check_schema(root)
v = cls(root, registry=registry, format_checker=cls.FORMAT_CHECKER)
print("jsonschema", jsonschema.__version__ if hasattr(jsonschema, "__version__") else "?", "validator", cls.__name__)
rc = 0
for f in sys.argv[2:]:
    doc = json.loads(pathlib.Path(f).read_text())
    errs = sorted(v.iter_errors(doc), key=lambda e: list(e.absolute_path))
    name = pathlib.Path(f).name
    print(f"{name}: specVersion {doc.get('specVersion')}, components {len(doc.get('components', []))}, errors {len(errs)}")
    for e in errs[:20]:
        print("  ", "/".join(map(str, e.absolute_path)) or "<root>", ":", e.message[:200])
    if errs:
        rc = 1
sys.exit(rc)
