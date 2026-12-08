"""Index canonical UTF16 names while preserving the original JCLS renderer.

The original first-equal-name behavior is retained, including duplicate input
names. The complete source/AST inverse is provided by the maintained projector.
This optimization is in the build tool and emits no game-side implementation.
"""
import importlib.util
from pathlib import Path

spec=importlib.util.spec_from_file_location('jcls_indexed_source_inverse',Path(__file__).with_name('normal-lambda-initializer-source.py'))
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def project(renderer):
    return F.project(renderer,[
        ("    for generated in manifest['generated']:\n",
         "    canonical_index = {}\n    for row in canonical:\n        canonical_index.setdefault(tuple(row['utf16']), row['id'])\n    for generated in manifest['generated']:\n"),
        ("        existing = next((row['id'] for row in canonical if row['utf16'] == units), None)\n",
         "        existing = canonical_index.get(tuple(units))\n"),
        ("            canonical.append(dict(id=existing, utf16=units, java_hash=hash_, literal=None))\n",
         "            canonical.append(dict(id=existing, utf16=units, java_hash=hash_, literal=None))\n            canonical_index[tuple(units)] = existing\n")],{})
