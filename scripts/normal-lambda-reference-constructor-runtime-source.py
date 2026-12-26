"""Reference constructor Class semantics and source-owned runtime metadata."""
import hashlib
import importlib.util
import json
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('reference_constructor_runtime_contract', 'normal-lambda-reference-constructor-source.py')
OLD = load('reference_constructor_runtime_mirrors', 'normal-lambda-instance-cohort-runtime-source.py')
C, B, V, MIRROR = F.C, OLD.B, OLD.V, OLD.MIRROR
require, clone = F.require, F.clone


_steps, INT_STEPS_INVERSE = F.BASE.project(V.steps, [
    ("elif code==25:result.append(('load',op['operand']['Local']))",
     "elif code in (21,25):result.append(('iload' if code==21 else 'load',op['operand']['Local']))"),
], {})


def semantics(blob, plan, record=None):
    require(plan['rule'] in F.RULES, 'Exact reference constructor rule required')
    require(F.conversion_shape(plan), 'Unexpected constructor conversion')
    raw = C.I.Source(blob)
    require(not plan['captures'] and raw.name == plan['generated_name'] and raw.parent == 'java/lang/Object'
            and raw.access == 0x1030 and raw.interfaces == [plan['interface']['name']]
            and not raw.fields and not raw.attrs, 'Exact zero-capture constructor Class required')
    require([(m['name'], m['descriptor'], m['access']) for m in raw.methods] == [
        ('<init>', '()V', 0x1002), ('$capture', plan['factory_descriptor'], 0x1009),
        (plan['sam_name'], plan['sam_descriptor'], 0x1011)], 'Exact constructor/factory/SAM declarations required')
    ctor = [('load', 0), (183, 'java/lang/Object', '<init>', '()V', False, None), (177,)]
    factory = [(187, raw.name), (89,), (183, raw.name, '<init>', '()V', False, None), (176,)]
    impl = plan['implementation']
    sam = [(187, impl['owner']), (89,)]
    for i, (erased, actual) in enumerate(zip(plan['sam_arguments'], plan['instantiated_arguments'])):
        sam.append(('iload' if plan['rule'] == F.PUBLIC_INT_FUNCTION_RULE else 'load', i + 1))
        if erased != actual:
            sam.append((192, actual if actual.startswith('[') else actual[1:-1]))
        if plan['rule'] == F.PUBLIC_BOOLEAN_RULE and i == 0:
            sam.append((182, 'java/lang/Boolean', 'booleanValue', '()Z', False, None))
        elif plan['rule'] == F.PRIVATE_INT_RULE or (plan['rule'] == F.PUBLIC_REF_INT_RULE and i == 1):
            sam.append((182, 'java/lang/Integer', 'intValue', '()I', False, None))
    sam += [(183, impl['owner'], '<init>', impl['descriptor'], False, None), (176,)]
    require([_steps(raw, m) for m in raw.methods] == [ctor, factory, sam],
            'Actual allocation/cast/constructor/allocated-object-return program differs')
    if record is not None:
        require(len(record['methods']) == 3, 'Complete recorded constructor methods required')
        for row, method in zip(record['methods'], raw.methods):
            code = raw.code(method)['bytes']
            require(row['code_length'] == len(code) and row['code_sha256'] == hashlib.sha256(code).hexdigest(),
                    'Actual recorded constructor Code differs')
    return dict(verified=True, independent_generated_Class_semantics=True, methods=3,
                original_Java_callees_executed=False, full_game_ready=False)


def record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == record['contract']['rule'],
            'Exact versioned constructor generator required')
    return semantics(blob, record['contract'], record)


record = clone(MIRROR.record, S=types.SimpleNamespace(record=F.record))
_normal_record, RECORD_INVERSE = F.BASE.project(B.normal_record, [
    ("expected=(CONSTRUCTOR.X if plan['rule']==CONSTRUCTOR.X.RULE else V.X).instruction_origin(plan)",
     "expected=F.instruction_origin(plan)"),
    ("require((mirror['loader']==0 and mirror['module']==0)if mirror['flags']&1 else(mirror['loader']>0 and mirror['module']>0),\n        'Explicit bootstrap or registered app mirror domain')",
     'qualified_mirror_record(record,mirror_authority)'),
], dict(F=F, record_semantics=record_semantics, qualified_mirror_record=MIRROR.qualified_mirror_record))


def validator(authority):
    return clone(_normal_record, mirror_authority=authority)


def normal_record(g, blob, cid, uid, fid, *, mirror_authority=None):
    return validator(mirror_authority)(g, blob, cid, uid, fid)


def namespace(*args):
    summary = json.loads(MIRROR.A.checked(args[5]['base']['batch_summary']).read_bytes())
    return clone(B.namespace, normal_record=validator(summary['class_literals']['index']))(*args)


def project_units(summary, *args, **kwargs):
    return clone(B.project_units, normal_record=validator(summary['class_literals']['index']))(summary, *args, **kwargs)


def render(records, sources, failure_symbol):
    assembly = load('reference_constructor_runtime_assembly', 'normal-lambda-reference-constructor-assembly.py')
    renderer, inverse = F.BASE.project(OLD.R.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']),'Exact original reference constructor contract required')"),
    ], dict(F=F, ASM=assembly))
    return dict(renderer(records, sources, failure_symbol), renderer_Source_inverse=inverse,
                real_runtime_graph_admitted=False)


_members = clone(OLD.R._members, PROFILE=types.SimpleNamespace(domain=lambda p: p['rule'] in F.RULES),
                 V=types.SimpleNamespace(C=C, I=C.I, semantics=semantics))


def members(sources, records, ns, assemblies, type_ids, nestmate_proof):
    cid, uid, fid = (ns['old_' + k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    for g in records:
        F.verify_contract(sources, g['contract'])
        normal_record(g, B.checked(g['class_file']).read_bytes(), cid, uid, fid,
                      mirror_authority=sources.summary['class_literals']['index'])
        cid += 1
        uid += 3
    require((cid, uid, fid) == tuple(ns[k] for k in ('type_capacity', 'method_capacity', 'field_capacity')),
            'Complete constructor member tail required')
    return _members(records, ns, assemblies, type_ids, nestmate_proof, reference_captures=True)


failure_storage = OLD.failure_storage
