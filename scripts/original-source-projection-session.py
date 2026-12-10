"""Bound repeated offline Source reads to one checked before/after session.

The original eligibility, Class readers and procedure comparison code remain
unchanged. This is build tooling, not a Java implementation or runtime gate.
"""
from pathlib import Path
import copy
import os
import re
import types


def clone(function, **bindings):
    value = types.FunctionType(function.__code__, dict(function.__globals__, **bindings),
                               function.__name__, function.__defaults__, function.__closure__)
    value.__kwdefaults__ = copy.copy(function.__kwdefaults__)
    return value


class ReadSession:
    def __init__(self, checker):
        if not callable(checker):
            raise ValueError('An explicit complete artifact checker is required')
        self._checker = checker
        self._records = {}
        self._closed = False
        self.calls = 0
        self.before_checks = 0

    @staticmethod
    def _stamp(path):
        value = path.stat()
        return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns

    def checked(self, ref):
        if self._closed:
            raise ValueError('The Source read session is already sealed')
        self.calls += 1
        digest = ref['digest']
        if (type(digest['size']) is not int or digest['size'] < 0
                or re.fullmatch('[0-9a-f]{64}', digest['sha256']) is None
                or ('sha1' in digest and re.fullmatch('[0-9a-f]{40}', digest['sha1']) is None)):
            raise ValueError('Explicit canonical artifact digests are required')
        path = Path(ref['path']).resolve(strict=True)
        key = os.path.normcase(str(path))
        stamp = self._stamp(path)
        old = self._records.get(key)
        if old:
            before = old['ref']['digest']
            if any(before[k] != digest[k] for k in ('size', 'sha256')):
                raise ValueError('Conflicting Source digest for the same artifact')
            if 'sha1' in before and 'sha1' in digest and before['sha1'] != digest['sha1']:
                raise ValueError('Conflicting Source SHA1 for the same artifact')
            if stamp != old['stamp']:
                raise ValueError('A pinned Source artifact changed during projection')
            if 'sha1' not in digest or 'sha1' in before:
                return path
        actual = Path(self._checker(ref)).resolve(strict=True)
        if actual != path or self._stamp(path) != stamp:
            raise ValueError('The checked Source identity changed while hashing')
        self.before_checks += 1
        self._records[key] = dict(ref=copy.deepcopy(ref), path=path, stamp=stamp)
        return path

    def finish(self):
        if self._closed:
            raise ValueError('A Source read session may be sealed only once')
        self._closed = True
        for record in self._records.values():
            path = record['path']
            if self._stamp(path) != record['stamp']:
                raise ValueError('A pinned Source artifact changed before sealing')
            actual = Path(self._checker(record['ref'])).resolve(strict=True)
            if actual != path or self._stamp(path) != record['stamp']:
                raise ValueError('The Source identity changed while sealing')
        return dict(verified=True, Source_only=True, checked_calls=self.calls,
                    unique_inputs=len(self._records), full_checks_before=self.before_checks,
                    full_checks_after=len(self._records), inputs_before_after_equal=True,
                    inputs=[copy.deepcopy(row['ref']) for row in self._records.values()],
                    Native_executed=False, Java_Code_or_runtime_admission=False)


def project_code(api, summary, classes, current, delta):
    """Run unchanged producer code with private, session-bound input readers."""
    original_reader, original_producer = api.original_class, api.project_code
    session = ReadSession(api.checked)
    reader = clone(original_reader, checked=session.checked)
    producer = clone(original_producer, checked=session.checked, original_class=reader)
    result = producer(summary, classes, current, delta)
    proof = session.finish()
    if api.original_class is not original_reader or api.project_code is not original_producer:
        raise ValueError('Published Source producer bindings changed')
    return result, dict(proof, private_producer_instance=True,
                        original_reader_code_unchanged=reader.__code__ is original_reader.__code__,
                        original_projection_code_unchanged=producer.__code__ is original_producer.__code__,
                        published_module_globals_modified=False)
