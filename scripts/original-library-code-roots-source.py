"""Inventory all original methods in a library, including bridges and callbacks.

Classify original Code against the locked self-backend cache. Unsupported Code
and native/abstract declarations stay explicit. Discovery supplies no Java or
runtime implementation and does not imply a complete dependency closure.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('library_original_source', 'original-source-delta.py')
I = load('library_original_Class', 'verify-translation-ir.py')
C = load('library_original_scope', 'normal-lambda-source.py')
require = A.require


def classify_class(host, blob, cached, current):
    require(not host['origin'].get('generated') and not host['origin'].get('transformed') and
            hashlib.sha256(blob).hexdigest() == host['origin']['sha256'], 'Exact untransformed original Class required')
    raw = I.Source(blob)
    require(raw.name == host['name'] and len(raw.methods) == len(host['method_ids']), 'Original Class inventory differs')
    require(cached['class_id'] == host['id'] and cached['source_sha256'] == host['origin']['sha256'],
            'Cached original Class identity differs')
    methods = {row['id']: row for row in cached['methods']}
    require(len(methods) == len(cached['methods']) and set(methods) == set(host['method_ids']), 'Complete unique cached method inventory required')
    result = dict(selected=[], original_method_roots=[], backend_work_required=[], abstract_or_native=[])
    for uid, original in zip(host['method_ids'], raw.methods):
        cached_method = methods[uid]
        code = raw.code(original)
        digest = hashlib.sha256(code['bytes']).hexdigest() if code is not None else None
        require((cached_method['name'], cached_method['descriptor'], cached_method['code_sha256']) ==
                (original['name'], original['descriptor'], digest), 'Cached method does not match original Code')
        row = dict(UID=uid, Class=host['id'], loader=host['origin']['loader'], owner=host['name'],
                   name=original['name'], descriptor=original['descriptor'], access=original['access'],
                   Class_SHA256=host['origin']['sha256'], Code_SHA256=digest,
                   bridge=bool(original['access'] & 0x40), synthetic=bool(original['access'] & 0x1000),
                   has_Java_Code=code is not None)
        if str(uid) in current['selected_methods']:
            identity = dict(class_id=host['id'], name=original['name'], descriptor=original['descriptor'],
                            code_sha256=digest, source_sha256=host['origin']['sha256'])
            require(code is not None and current['selected_methods'][str(uid)] == identity, 'Selected original method identity differs')
            result['selected'].append(row)
        elif code is None:
            require(original['access'] & (0x100 | 0x400), 'A concrete Java method requires Code')
            result['abstract_or_native'].append(dict(row, native=bool(original['access'] & 0x100), abstract=bool(original['access'] & 0x400)))
        else:
            require('boom_m' + str(uid) not in current['selected_function_sha256'], 'Original executable prefix is inconsistent')
            supported = (cached_method['assembly_emitted'] and cached_method['operand_verified'] and
                         cached_method['stage'] == 'assembly_emitted_unlinked' and cached_method['diagnostic'] is None)
            if supported:
                require(cached_method['assembly_unit'] is not None, 'Emitted original Code requires a cache unit')
                result['original_method_roots'].append(dict(row, assembly_unit=cached_method['assembly_unit']))
            else:
                result['backend_work_required'].append(dict(row, cached_stage=cached_method['stage'],
                                                           diagnostic=cached_method['diagnostic']))
    return result


def discover(sources, current, class_ids):
    wanted = list(class_ids)
    require(wanted and len(wanted) == len(set(wanted)) and
            all(type(cid) is int and 0 <= cid < len(sources.classes) and sources.classes[cid]['id'] == cid for cid in wanted),
            'Unique nonempty original Class scope required')
    pending = set(wanted)
    cached, inputs = {}, []
    for shard in sources.summary['shards']:
        if not pending:
            break
        with zipfile.ZipFile(shard['zip']['path']) as archive:
            names = {f'classes/{cid:06}.json': cid for cid in pending}
            selected = set(archive.namelist()) & set(names)
            if not selected:
                continue
            A.checked(shard['zip'])
            inputs.append(shard['zip'])
            for name in sorted(selected):
                cid = names[name]
                cached[cid] = json.loads(archive.read(name))
                pending.remove(cid)
    require(not pending, 'All scoped original Classes require cached records')
    result = dict(selected=[], original_method_roots=[], backend_work_required=[], abstract_or_native=[])
    for cid in sorted(wanted):
        host = sources.classes[cid]
        blob, backing = A.original_class(sources.summary, host)
        classified = classify_class(host, blob, cached[cid], current)
        for key in result:
            result[key] += classified[key]
        inputs += backing
    inputs += [A.artifact(__file__), A.artifact(A.__file__), A.artifact(I.__file__)]
    unique = {str(Path(ref['path']).resolve()).casefold(): ref for ref in inputs}
    for ref in unique.values():
        A.checked(ref)
    return dict(result, verified=True, class_ids=sorted(wanted),
                original_method_count=sum(len(rows) for rows in result.values()),
                bridge_and_synthetic_methods_included=True, source_selection_changed=False,
                Java_implementations_supplied=0, Native_executed=False, full_game_ready=False,
                inputs=list(unique.values()), inputs_before_after_equal=True)
