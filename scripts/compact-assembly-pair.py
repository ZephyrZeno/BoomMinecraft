"""Build a reproducible pair of ML64 objects from a regenerable source projection.

Only the current assembly text is temporary. Each invocation creates a distinct
object, with the same assembler paths so the full COFF comparison ignores only
the four-byte file timestamp. The caller supplies the pinned source recipe.
"""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1] / '.boom'


def _check(value, message):
    if not value:
        raise ValueError(message)


def _digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _normalized(path):
    """Retain sections, symbols, debug data, string table and all relocations."""
    with path.open('rb') as stream:
        head = stream.read(20)
        _check(len(head) == 20, 'Truncated ML64 object')
        machine, sections, _, symbols, count, optional, _ = struct.unpack('<HHIIIHH', head)
        length = os.fstat(stream.fileno()).st_size
        strings = symbols + 18 * count
        _check(machine == 0x8664 and not optional and sections and count
               and 20 + 40 * sections <= symbols and strings + 4 <= length,
               'Invalid AMD64 COFF layout')
        stream.seek(strings)
        size, = struct.unpack('<I', stream.read(4))
        _check(size >= 4 and strings + size == length, 'Invalid COFF string table')
        stream.seek(20)
        digest = hashlib.sha256(head[:4] + bytes(4) + head[8:])
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
        return digest.hexdigest()


def _run(assembler, source, obj, log):
    work = source.parent
    with log.open('xb') as stream:
        result = subprocess.run([str(assembler), '/nologo', '/c', '/Fo' + str(obj), str(source)],
                                cwd=work, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
                                env=dict(os.environ, TMP=str(work), TEMP=str(work)), timeout=900)
    _check(result.returncode == 0, f'ML64 failed, see {log}')


def build(assembler, directory, source, *, expected_sha256, reserve_bytes, object_budget):
    """Accept a fresh output directory below .boom and a positive per-object budget."""
    assembler = Path(assembler).resolve(strict=True)
    directory = Path(directory)
    root = ROOT.resolve(strict=True)
    _check(directory.is_absolute() and directory.resolve() == directory
           and directory.parent.resolve(strict=True).is_relative_to(root)
           and not os.path.lexists(directory), 'Expected fresh private assembly directory')
    _check(isinstance(source, bytes) and source and hashlib.sha256(source).hexdigest() == expected_sha256,
           'Assembly source differs from its projection')
    _check(type(reserve_bytes) is type(object_budget) is int and reserve_bytes >= 0 and object_budget > 0,
           'Invalid assembly storage budget')
    required = reserve_bytes + 2 * object_budget + len(source)
    _check(shutil.disk_usage(directory.parent).free >= required, 'Insufficient local assembly space')
    directory.mkdir()
    tool_hash = _digest(assembler)
    normalized = []
    outputs = []
    with tempfile.TemporaryDirectory(prefix='input-', dir=directory) as temp:
        work = Path(temp)
        _check(work.resolve(strict=True) == work and work.parent == directory, 'Unexpected assembly path')
        asm, obj = work / 'unit.asm', work / 'unit.obj'
        with asm.open('xb') as stream:
            stream.write(source)
        for stem in ('actual', 'canonical'):
            target = directory / (stem + '.obj')
            _check(not os.path.lexists(obj) and not os.path.lexists(target) and _digest(asm) == expected_sha256,
                   'Stale assembler input or output')
            _check(shutil.disk_usage(work).free >= reserve_bytes + object_budget, 'Assembly reserve exhausted')
            _run(assembler, asm, obj, directory / (stem + '.log'))
            _check(obj.resolve(strict=True) == obj and obj.is_file() and obj.stat().st_size <= object_budget
                   and _digest(asm) == expected_sha256 and _digest(assembler) == tool_hash,
                   'Assembly input changed or output exceeded the budget')
            normalized.append(_normalized(obj))
            # The move remains within the same new directory. Do not replace an existing object.
            _check(target.resolve() == target and not os.path.lexists(target), 'Unexpected assembly destination')
            obj.rename(target)
            outputs.append(target)
    _check(not os.path.samefile(*outputs) and normalized[0] == normalized[1]
           and [_normalized(p) for p in outputs] == normalized, 'Independent ML64 object comparison failed')
    return dict(projected_sha256=expected_sha256, normalized_sha256=normalized[0],
                paired_sha256=normalized[1], assembler_sha256=tool_hash, source_bytes=len(source),
                objects=[dict(name=p.name, size=p.stat().st_size, sha256=_digest(p)) for p in outputs])
