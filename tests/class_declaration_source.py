"""Finite Source tests for the original abstract declaration selection domain."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def run(args):
    D = load('declaration_test_API', ROOT / 'scripts/class-declaration-source.py')
    A = load('declaration_test_refs', ROOT / 'scripts/class-shared-archive-source.py')
    P = load('declaration_test_Class', ROOT / 'scripts/verify-translation-ir.py')
    proof = json.loads(args.source_verification.read_bytes())
    selection = json.loads(Path(proof['outputs']['selection']['path']).read_bytes())
    with Path(proof['inputs']['catalogue']['path']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    with zipfile.ZipFile(proof['inputs']['original_JAR']['path']) as jar:
        raw = {cid: jar.read(row['origin']['jar_entry']) for cid, row in classes.items()
            if row['origin']['source_id'] == proof['origin_source_id'] and row['origin']['loader'] == 'vanilla-application'}
    kwargs = dict(namespace=proof['namespace'], epoch=proof['Source_epoch'], closure=proof['original_selection'],
        sourcev=proof['original_SourceV'], origin=proof['origin_source_id'], classes=classes, raw=raw)
    cases = []
    def reject(name, action):
        try:
            action()
        except ValueError as error:
            cases.append(dict(name=name, rejected=True, reason=str(error)))
        else:
            raise AssertionError('Accepted invalid declaration Source: ' + name)
    verified, actual = D.validate(args.source_verification, **kwargs)
    assert sorted(actual) == proof['selected_declaration_classes']
    cases.append(dict(name='whole_selected_inventory_actual_shard_metadata_replay', passed=True,
        classes=len(actual), abstract_declarations=proof['selected_abstract_declarations']))
    record = next(row for row in selection['records'] if row['methods'])
    cid = record['class_id']
    compiler = dict(class_id=cid, name=record['name'], source_sha256=record['original_Class_SHA256'],
        methods=[method['compiler'] for method in record['methods']])
    bad = copy.deepcopy(compiler)
    bad['class_id'] += 1
    reject('wrong_compiler_ClassID', lambda: D.declaration_inventory(classes[cid], raw[cid], bad, P))
    bad = copy.deepcopy(compiler)
    bad['methods'] = bad['methods'][:-1]
    reject('partial_original_method_inventory', lambda: D.declaration_inventory(classes[cid], raw[cid], bad, P))
    # Use an actual original same-JAR interface with a Java body, rather than
    # an invented executable backend for an abstract declaration.
    code_cid = next(key for key, data in raw.items() if P.Source(data).access & 0x600 == 0x600
        and any(P.Source(data).code(method) is not None for method in P.Source(data).methods))
    cls = classes[code_cid]
    shard_path = Path(proof['inputs']['compiler_shard/' + str(code_cid // 256)]['path'])
    with zipfile.ZipFile(shard_path) as archive:
        code_compiler = json.loads(archive.read(f'classes/{code_cid:06}.json'))
    reject('actual_interface_with_Code', lambda: D.declaration_inventory(cls, raw[code_cid], code_compiler, P))
    # A controlled, non-admitted Classfile mutation exercises the native bit.
    # It is never written into a runtime or presented as an original Class.
    data = bytearray(raw[cid])
    reader = P.Reader(data)
    reader.take(8)
    count, index = reader.u2(), 1
    while index < count:
        tag = reader.u1()
        if tag == 1:
            reader.take(reader.u2())
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            reader.take(4)
        elif tag in (5, 6):
            reader.take(8)
            index += 1
        elif tag in (7, 8, 16, 19, 20):
            reader.take(2)
        elif tag == 15:
            reader.take(3)
        else:
            raise AssertionError('Unexpected original CP tag')
        index += 1
    reader.take(6)
    reader.take(2 * reader.u2())
    for _ in range(reader.u2()):
        reader.take(6)
        for _ in range(reader.u2()):
            reader.take(2)
            reader.take(reader.u4())
    assert reader.u2() > 0
    offset = reader.position
    flags = int.from_bytes(data[offset:offset + 2], 'big')
    data[offset:offset + 2] = (flags | 0x100).to_bytes(2, 'big')
    mutated = copy.deepcopy(classes[cid])
    native_compiler = copy.deepcopy(compiler)
    mutated['origin']['sha256'] = native_compiler['source_sha256'] = hashlib.sha256(data).hexdigest()
    reject('controlled_nonadmitted_native_declaration', lambda: D.declaration_inventory(mutated, bytes(data), native_compiler, P))
    def metadata(row):
        methods = [{key: value for key, value in method.items() if not key.startswith(('NMTH_', 'MHRM_'))} for method in row['methods']]
        return D.metadata_declaration(classes[row['class_id']], methods, row['TYPE'], row['TypeRow16'],
            row['JCLS_Row48_Source'], row['MHRM_ClassRows64_Source'], row['MHRM_method_range'], row['NMTH_range'],
            {method['NMTH_record']: method['NMTH_Source'] for method in row['methods']},
            {method['NMTH_record']: method['name'].encode('utf-16-le', 'surrogatepass') for method in row['methods']},
            {(method['NMTH_record'], kind): method[key] for method in row['methods'] for kind, key in
                [('params', 'NMTH_parameter_payload'), ('exceptions', 'NMTH_exception_payload')]},
            {method['method_id']: method['MHRM_CallerSensitive'] for method in row['methods']})
    bad = copy.deepcopy(record)
    lines = bad['methods'][0]['NMTH_Source'].splitlines(keepends=True)
    length, returns = map(int, lines[4].strip()[6:].split(','))
    lines[4] = f' DWORD {length},{returns ^ 1}\n'
    bad['methods'][0]['NMTH_Source'] = ''.join(lines)
    reject('actual_NMTH_wrong_return_TYPE', lambda: metadata(bad))
    bad = copy.deepcopy(next(row for row in selection['records'] if any(method['parameter_types'] for method in row['methods'])))
    method = next(method for method in bad['methods'] if method['parameter_types'])
    method['NMTH_parameter_payload'][0] ^= 1
    reject('actual_NMTH_wrong_parameter_TYPE', lambda: metadata(bad))
    bad = copy.deepcopy(record)
    bad['methods'][0]['NMTH_Source'] = bad['methods'][0]['NMTH_Source'].rsplit(' QWORD 0\n', 1)[0] + ' QWORD 1\n'
    reject('nonzero_declaration_backend', lambda: metadata(bad))
    reject('wrong_namespace_epoch', lambda: D.validate(args.source_verification, **{**kwargs, 'epoch': proof['Source_epoch'] ^ 1}))
    with tempfile.TemporaryDirectory(prefix='declaration-source-test-', dir=ROOT / '.boom') as directory:
        directory = Path(directory)
        tampered = copy.deepcopy(selection)
        tampered['records'][0]['TYPE']['source_sha256'] = '0' * 64
        selection_ref = A.save(directory / 'selection.json', tampered)
        receipt = copy.deepcopy(proof)
        receipt['outputs']['selection'] = selection_ref
        receipt_ref = A.save(directory / 'verification.json', receipt)
        reject('record_mutation_with_recomputed_digest', lambda: D.validate(receipt_ref['path'], **kwargs))
    result = dict(schema='class_declaration_Source_tests_v1', verified=True, Source_only=True,
        Source_verification=A.artifact(args.source_verification), Source_API=A.artifact(D.__file__),
        test_API=A.artifact(__file__), cases=cases, case_count=len(cases),
        Code_or_native_fallback_admitted=False, ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    if args.family_verification:
        F = load('declaration_family_tests', ROOT / 'scripts/class-archive-family-source.py')
        family, definition, archive = F.validate(args.family_verification)
        assert family['coverage'] == [0, 0, 0] and family['new_Java_IDs'] == 0
        assert not family['state_seeded'] and all(set(row['dependencies']) <= {item['class_id'] for item in definition['rows']} for row in definition['rows'])
        assert set(actual) & {item['class_id'] for item in definition['rows']}
        result['family_Source_verification'] = A.artifact(args.family_verification)
        result['family_whole_two_data_TU_replay'] = True
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    return A.save(args.receipt, result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--family-verification', type=Path)
    parser.add_argument('--receipt', type=Path, required=True)
    print(json.dumps(run(parser.parse_args())), flush=True)
