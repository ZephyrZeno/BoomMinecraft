"""Create immutable paired assembler inputs without duplicating source storage.

The actual and canonical paths remain distinct. Assemblers still run separately
and produce separate objects; sharing a source file is not machine-code proof.
Existing paths are never replaced or removed.
"""
from pathlib import Path
import hashlib
import os

ROOT = Path(__file__).resolve().parents[1]


def _matches(path, content):
    """Compare without allocating a second copy of a large assembly unit."""
    view = memoryview(content)
    with path.open('rb') as stream:
        for offset in range(0, len(view), 1 << 20):
            block = view[offset:offset + (1 << 20)]
            if stream.read(len(block)) != block:
                return False
        return not stream.read(1)


def write_sources(actual, canonical, content, *, source=None):
    """Optionally share the immutable, already projected input with both assembler runs.

    The caller pins the source in its input manifest and checks it again after
    assembly. Only fresh assembly paths may share storage. Object files must
    still come from separate assembler invocations.
    """
    if os.path.lexists(actual) or os.path.lexists(canonical):
        raise FileExistsError('Paired assembly inputs must both be fresh')
    actual, canonical = Path(actual).resolve(), Path(canonical).resolve()
    if not isinstance(content, bytes) or not content:
        raise ValueError('Nonempty immutable assembly bytes required')
    if (actual == canonical or actual.parent != canonical.parent or
            actual.suffix != '.asm' or canonical.suffix != '.asm' or
            not actual.is_relative_to(ROOT / '.boom')):
        raise ValueError('Distinct assembly paths in one ignored build directory required')
    if source is None:
        with actual.open('xb') as stream:
            stream.write(content)
    else:
        source = Path(source).resolve(strict=True)
        if (not source.is_relative_to(ROOT / '.boom') or source.suffix != '.asm'
                or not source.is_file() or not _matches(source, content)):
            raise ValueError('Expected the exact immutable assembly under the ignored build directory')
        os.link(source, actual)
        if not os.path.samefile(source, actual) or not _matches(actual, content):
            raise RuntimeError('Projected assembly changed while sharing its storage')
    os.link(actual, canonical)
    if not os.path.samefile(actual, canonical):
        raise RuntimeError('Paired source storage was not shared')
    result = dict(actual=str(actual), canonical=str(canonical), bytes=len(content),
                  sha256=hashlib.sha256(content).hexdigest(),
                  distinct_input_paths=True, shared_source_storage=True,
                  separate_assembler_runs_and_objects_required=True,
                  existing_paths_replaced=False, files_deleted=False)
    if source is not None:
        result.update(projected_source=str(source), avoided_copy_bytes=len(content))
    return result
