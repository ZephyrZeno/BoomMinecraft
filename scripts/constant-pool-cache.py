"""Inspect or restore a historical constant-pool comparison file.

The original link uses constant-pool-rom.obj. A restored file reproduces the
bytes recorded by a previous comparison, never a fresh compiler verification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile


PRIMARY = 'constant-pool-rom.obj'
COPY = 'constant-pool-canonical.obj'


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _regular(path, directory=False):
    info = path.lstat()
    _require(not getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
             and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
             f'Unexpected type or link at {path}')
    if not directory:
        _require(info.st_nlink == 1, f'Not a private file at {path}')
    return info


def _verify(path, digest):
    _require(_regular(path).st_size == digest['size'], 'Incorrect pool size')
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    _require(actual == digest['sha256'], 'Incorrect pool content')


def inspect_pair(root, build, proof_sha256):
    """Use a pinned source-only proof, never follow paths supplied by the proof."""
    root = Path(root).absolute()
    _require(root.name == '.boom' and '..' not in root.parts, 'Expected local cache')
    _require(re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*-v[0-9]+-[a-z]', build), 'Bad build name')
    directory = root / build / 'cp-source-a'
    for folder in (*reversed(directory.parents), directory):
        _regular(folder, directory=True)
    proof = directory / 'verification.json'
    _require(_regular(proof).st_size <= 1 << 20, 'Oversized pool proof')
    data = proof.read_bytes()
    _require(hashlib.sha256(data).hexdigest() == proof_sha256, 'Wrong pool proof')
    record = json.loads(data)
    _require(all(record[key] is True for key in
                 ('verified', 'Source_only', 'complete_previous_ROM_replay')), 'Incomplete proof')
    row, = record['readonly_data_objects']
    _require(row['role'] == 'ConstantPool-ROM' and row['complete_COFF_equal'] is True
             and row['complete_custom_readonly_COFF_replay'] is True, 'Unverified comparison')
    source, target = directory / PRIMARY, directory / COPY
    digest = row['object']['digest']
    _require(Path(row['object']['path']) == source
             and Path(row['canonical_object']['path']) == target
             and row['canonical_object']['digest'] == digest, 'Mismatched pool references')
    _require(type(digest['size']) is int and digest['size'] > 0
             and re.fullmatch('[0-9a-f]{64}', digest['sha256']), 'Bad pool digest')
    _verify(source, digest)
    if os.path.lexists(target):
        _verify(target, digest)
    return source, target, digest


def stage_copy(source, digest, scratch):
    """Copy to exclusive scratch space, then verify what reached disk."""
    staged = Path(scratch) / COPY
    with source.open('rb') as src, staged.open('xb') as dst:
        while block := src.read(2 << 20):
            dst.write(block)
    _verify(staged, digest)
    return staged


def restore(root, build, proof_sha256):
    source, target, digest = inspect_pair(root, build, proof_sha256)
    if os.path.lexists(target):
        raise FileExistsError(target)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix='replay-') as scratch:
        staged = stage_copy(source, digest, scratch)
        # Publish only the complete copy, without replacing a concurrent writer.
        os.link(staged, target)
    _verify(target, digest)
    return target


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', help='Build folder directly under .boom')
    parser.add_argument('proof_sha256', help='Pinned digest of cp-source-a/verification.json')
    parser.add_argument('--restore', action='store_true', help='Recreate a missing comparison file')
    args = parser.parse_args()
    cache = Path(__file__).resolve().parents[1] / '.boom'
    if args.restore:
        print(restore(cache, args.build, args.proof_sha256))
    else:
        _, path, _ = inspect_pair(cache, args.build, args.proof_sha256)
        print('verified' if path.exists() else 'restorable')
