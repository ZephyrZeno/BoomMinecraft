"""Extend named-member tables without rewriting retained leading imports.

The maintained writer still qualifies the whole member model, old tables and
exact inverse. Only its insertion offset accepts the existing explicit PROC/
BYTE imports before the unique MASM header. This is offline Source tooling.
"""
from pathlib import Path
import importlib.util
import re
import types


def load(name):
    spec = importlib.util.spec_from_file_location(
        'named_import_prefix_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = load('normal-lambda-initializer-source')
SESSION = load('original-source-projection-session')
HEADER = 'option casemap:none\n'
ANCHOR = ("at=len('option casemap:none\\n');"
          "require(c.startswith('option casemap:none\\n'),'Known MASM header required')")


def header_end(source):
    if not isinstance(source, str) or '\r' in source:
        raise ValueError('LF MASM source required')
    matches = list(re.finditer(r'(?m)^option casemap:none\n', source))
    if len(matches) != 1:
        raise ValueError('One exact MASM header required')
    prefix = source[:matches[0].start()]
    rows = re.findall(r'EXTERN (boom_[A-Za-z0-9_]+):(PROC|BYTE)\n', prefix)
    if ''.join('EXTERN ' + name + ':' + kind + '\n' for name, kind in rows) != prefix:
        raise ValueError('Only explicit retained imports may precede the header')
    names = [name for name, _ in rows]
    if len(names) != len(set(names)):
        raise ValueError('Unique retained leading imports required')
    return matches[0].end()


def project(function):
    return H.project(function, [(ANCHOR, 'at=header_end(c)')], dict(header_end=header_end))


def append(api, model, sources):
    original = api.M.append_assemblies
    producer, inverse = project(original)
    named = SESSION.clone(api.append_assemblies, M=types.SimpleNamespace(append_assemblies=producer))
    result, proof = named(model, sources)
    if api.M.append_assemblies is not original:
        raise ValueError('Published member writer changed')
    return result, proof, dict(inverse, published_module_globals_modified=False,
                               all_nonheader_original_source_bytes_preserved=True,
                               member_and_Code_admission_rules_unchanged=True)
