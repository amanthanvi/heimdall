import json, sys, copy, pathlib
import jsonschema
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource
sd = pathlib.Path(sys.argv[1]); store = {}
for p in sd.glob("*.schema.json"):
    s = json.loads(p.read_text()); r = Resource.from_contents(s); store[s["$id"]] = r; store[p.name] = r
fetched = []
def retrieve(uri):
    fetched.append(uri); raise NoSuchResource(ref=uri)
reg = Registry(retrieve=retrieve).with_resources(store.items())
root = json.loads((sd / "bom-1.5.schema.json").read_text())
v = jsonschema.Draft7Validator(root, registry=reg, format_checker=jsonschema.Draft7Validator.FORMAT_CHECKER)
base = json.loads(pathlib.Path(sys.argv[2]).read_text())
def n(doc): return len(list(v.iter_errors(doc)))
a = copy.deepcopy(base); a["components"][0]["type"] = "not-a-type"
b = copy.deepcopy(base); b["components"][0]["licenses"] = [{"license": {"id": "NOT-AN-SPDX-ID"}}]
c = copy.deepcopy(base); c["bomFormat"] = "SPDX"
print("control bad component type errors:", n(a))
print("control bad SPDX id (spdx.schema.json via $ref) errors:", n(b))
print("control bad bomFormat errors:", n(c))
print("unmodified errors:", n(base))
print("non-local retrievals attempted:", fetched)
sys.exit(0 if n(a) and n(b) and n(c) and not n(base) and not fetched else 1)
