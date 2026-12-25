"""Rebuild a validated assembly pair for LINK, retaining one physical object."""
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import re
import shutil
import tempfile


_spec = importlib.util.spec_from_file_location(
    'streamed_assembly', Path(__file__).with_name('stream-assembly-pair.py'))
STREAM = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STREAM)
check = STREAM.check


def _hash(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def rebuild(assembler, directory, source, prior, *, reserve_bytes, object_budget, timeout=900):
    """Compare two fresh assemblies with each other and a pinned previous pair.

    The cross-build digest disregards the CodeView output name and timestamp.
    The two new assemblies must still agree on everything except the timestamp.
    """
    hashes = prior.get('object_sha256')
    check(isinstance(hashes, list) and len(hashes) == 2 and all(map(_hash, hashes))
          and _hash(prior.get('replay_sha256')) and _hash(prior.get('normalized_sha256'))
          and prior['normalized_sha256'] == prior.get('paired_sha256')
          and type(prior.get('object_bytes')) is int and prior['object_bytes'] > 0,
          'A verified pair with a replay digest is required')
    check(isinstance(source, bytes) and len(source) == prior.get('source_bytes')
          and sha256(source).hexdigest() == prior.get('projected_sha256'), 'Changed assembly source')
    tool = Path(assembler).resolve(strict=True)
    directory = Path(directory)
    check(STREAM.PAIR._digest(tool) == prior.get('assembler_sha256'), 'Changed assembler')
    objects, receipt = STREAM.build(tool, directory, source,
                                     expected_sha256=prior['projected_sha256'],
                                     reserve_bytes=reserve_bytes, object_budget=object_budget,
                                     timeout=timeout, replay=True)
    check(receipt['assembler_sha256'] == prior['assembler_sha256']
          and receipt['replay_sha256'] == prior['replay_sha256'], 'Object replay differs')
    first = objects[0]
    del objects
    output = directory / 'actual.obj'
    check(shutil.disk_usage(directory).free >= reserve_bytes + len(first),
          'Insufficient space to publish the link input')
    with tempfile.TemporaryDirectory(dir=directory, prefix='publish-') as temp:
        stage = Path(temp) / 'unit.obj'
        with stage.open('xb') as out:
            out.write(first)
        check(stage.stat().st_size == receipt['object_bytes']
              and STREAM.PAIR._digest(stage) == receipt['object_sha256'][0]
              and STREAM.PAIR._normalized(stage) == receipt['normalized_sha256'],
              'Written object differs from paired assembly')
        # Publish an already verified file atomically, refusing an existing target.
        os.link(stage, output)
    return dict(pair=receipt, object=dict(name=output.name, size=receipt['object_bytes'],
                                         sha256=receipt['object_sha256'][0]))
