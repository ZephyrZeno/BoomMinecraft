"""Create immutable paired assembler inputs without duplicating source storage.

The actual and canonical paths remain distinct. Assemblers still run separately
and produce separate objects; sharing a source file is not machine-code proof.
Existing paths are never replaced or removed.
"""
from pathlib import Path
import hashlib
import os

ROOT = Path(__file__).resolve().parents[1]


def write_sources(actual, canonical, content):
    actual, canonical = Path(actual).resolve(), Path(canonical).resolve()
    if not isinstance(content, bytes) or not content:
        raise ValueError('Nonempty immutable assembly bytes required')
    if (actual == canonical or actual.parent != canonical.parent or
            actual.suffix != '.asm' or canonical.suffix != '.asm' or
            not actual.is_relative_to(ROOT / '.boom')):
        raise ValueError('Distinct assembly paths in one ignored build directory required')
    if os.path.lexists(actual) or os.path.lexists(canonical):
        raise FileExistsError('Paired assembly inputs must both be fresh')
    with actual.open('xb') as stream:
        stream.write(content)
    os.link(actual, canonical)
    if not os.path.samefile(actual, canonical):
        raise RuntimeError('Paired source storage was not shared')
    return dict(actual=str(actual), canonical=str(canonical), bytes=len(content),
                sha256=hashlib.sha256(content).hexdigest(),
                distinct_input_paths=True, shared_source_storage=True,
                separate_assembler_runs_and_objects_required=True,
                existing_paths_replaced=False, files_deleted=False)
