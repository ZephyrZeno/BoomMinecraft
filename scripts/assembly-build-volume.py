"""Allocate immutable heavy build outputs on a local volume.

Keep a small, verifiable index in the checkout's .boom directory. The second
drive contains only generated files. No filesystem links or file moves are
needed. All existing input and launch validators still see regular files.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid


ROOT = Path(__file__).resolve().parents[1]
INDEX = 'build-volume.json'
OWNER = 'build-owner.json'
SCHEMA = 'boom-assembly-build-volume-v1'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plain(path):
    """Reject traversal, junctions and symlinks before creating any files."""
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Absolute path without traversal required')
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        require(':' not in part and not part.endswith((' ', '.')), 'Ambiguous name')
        cursor /= part
        try:
            st = cursor.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(st.st_mode) and not getattr(st, 'st_file_attributes', 0) & 0x400,
                'Unexpected filesystem link')
    require(path.resolve(strict=False) == path, 'Unexpected path alias')
    return path


def paths(stage, drive):
    stage, drive = plain(stage), plain(drive)
    require(stage.parent == ROOT / '.boom' and stage.is_dir() and
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', stage.name), 'Invalid project build directory')
    if os.name == 'nt':
        require(re.fullmatch(r'[A-Za-z]:\\', str(drive)), 'Local drive root required')
        import ctypes
        kind = ctypes.WinDLL('kernel32').GetDriveTypeW
        kind.argtypes, kind.restype = [ctypes.c_wchar_p], ctypes.c_uint
        require(kind(str(drive)) == 3, 'Fixed local drive required')
    require(drive.is_dir(), 'Build drive is not mounted')
    key = hashlib.sha256(os.fsencode(os.path.normcase(str(ROOT)))).hexdigest()[:20]
    output = plain(drive / 'BoomMinecraft' / '.boom' / ('builds-' + key) / stage.name)
    return plain(stage / INDEX), output


def descriptor(stage, output, token):
    return dict(schema=SCHEMA, checkout=str(ROOT), stage=str(stage), directory=str(output), token=token)


def write_new(path, value):
    with plain(path).open('xb') as target:
        if isinstance(value, bytes):
            target.write(value)
        elif isinstance(value, str):
            target.write(value.encode('utf-8'))
        else:
            for piece in json.JSONEncoder(ensure_ascii=False, separators=(',', ':')).iterencode(value):
                target.write(piece.encode('utf-8'))
            target.write(b'\n')


class BuildVolume:
    def __init__(self, stage, drive):
        self.index, self.directory = paths(stage, drive)
        self.owner = plain(self.directory / OWNER)
        require(self.directory.is_dir(), 'Missing build directory')
        receipt = json.loads(self.index.read_bytes())
        token = receipt.get('token', '')
        require(isinstance(token, str) and re.fullmatch('[a-f0-9]{32}', token) and
                receipt == descriptor(self.index.parent, self.directory, token)
                and receipt == json.loads(self.owner.read_bytes()), 'Build directory does not match its index')

    @classmethod
    def create(cls, stage, drive, *, minimum_bytes=0):
        index, output = paths(stage, drive)
        require(type(minimum_bytes) is int and minimum_bytes >= 0, 'Invalid space reservation')
        require(shutil.disk_usage(drive).free >= minimum_bytes, 'Insufficient space on the build volume')
        if index.exists() or output.exists():
            raise FileExistsError('Build volume stage already allocated')
        output.mkdir(parents=True)
        receipt = descriptor(index.parent, output, uuid.uuid4().hex)
        write_new(output / OWNER, receipt)
        write_new(index, receipt)
        return cls(stage, drive)

    def path(self, relative):
        relative = Path(relative)
        require(relative.parts and not relative.anchor and '..' not in relative.parts and
                all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', part) for part in relative.parts),
                'Build-relative file or directory required')
        require(relative.parts[0].casefold() != OWNER.casefold(), 'Reserved owner filename')
        return plain(self.directory / relative)

    def write(self, relative, value):
        path = self.path(relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        write_new(path, value)
        return path

    def copy_verified(self, relative, source, expected_sha256):
        """Replicate the verified runtime next to its executable on another drive."""
        source = plain(source)
        require(source.is_file() and re.fullmatch('[0-9a-f]{64}', expected_sha256), 'Expected file and SHA-256')
        with source.open('rb') as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected_sha256, 'Source digest changed')
            stream.seek(0)
            dest = self.path(relative)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as target:
                shutil.copyfileobj(stream, target)
        with dest.open('rb') as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected_sha256, 'Copy digest changed')
        return dest
