"""Lay out and lower captured, static reference and boxed-long Suppliers together.

The caller supplies one immutable prior namespace and the selected original
methods. All generated methods use the existing assembly frame and exception
protocols. The class writer and runtime profiles are private to this cohort.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAPTURED = _load('normal-lambda-private-supplier-runtime')
LONG = _load('normal-lambda-long-supplier-runtime-source')
STATIC = LONG.F
M = LONG.M
C, require = M.C, M.require


def check(plan):
    if plan['rule'] == CAPTURED.OWN.RULE:
        return CAPTURED.check(plan)
    if plan['rule'] == STATIC.RULE:
        require(STATIC.boxed_domain(plan), 'Expected the original Long.valueOf adaptation')
        return True
    require(plan['rule'] == C.RULE and STATIC.domain(plan)
            and plan['factory_descriptor'] == '()Ljava/util/function/Supplier;'
            and plan['interface']['name'] == STATIC.SUPPLIER and plan['sam_name'] == 'get'
            and plan['sam_descriptor'] == '()Ljava/lang/Object;'
            and plan['implementation_result'] == plan['instantiated_result']
            and not plan['captures'] and not plan['implementation_arguments']
            and plan['implementation_member']['class_id'] == plan['host']['class_id'],
            'Expected an exact static reference Supplier')
    return True


def _runtime(plan):
    check(plan)
    if plan['rule'] == CAPTURED.OWN.RULE:
        return CAPTURED.PROFILE.PRIVATE
    return LONG.R.STATIC


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    _, args = raw.bootstraps[bootstrap]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Standard metafactory arguments required')
    kind = C.handle(raw, args[1])['reference_kind']
    require(kind in (6, 7), 'Expected a static or own private implementation')
    reader = CAPTURED if kind == 7 else STATIC
    plan = reader.site(sources, host, constant)
    require(check(plan) and plan['implementation']['reference_kind'] == kind
            and (plan['rule'] == CAPTURED.OWN.RULE) == (kind == 7), 'Factory handle changed')
    return plan


def verify_contract(sources, plan):
    check(plan)
    reader = CAPTURED if plan['rule'] == CAPTURED.OWN.RULE else STATIC
    require(reader.verify_contract(sources, plan), 'Supplier source contract differs')
    return True


def rule_counts(records):
    result = dict(own_private_REF7=0, static_reference=0, static_boxed_long=0)
    keys = {CAPTURED.OWN.RULE: 'own_private_REF7', C.RULE: 'static_reference', STATIC.RULE: 'static_boxed_long'}
    for record in records:
        plan = record['contract']
        check(plan)
        result[keys[plan['rule']]] += 1
    return result


def _compose():
    profile = M.private_module(M, STATIC=LONG.R.STATIC, PRIVATE=CAPTURED.PROFILE.PRIVATE,
                               PRIVATE_ASM=CAPTURED.PROFILE.PRIVATE_ASM, _runtime=_runtime,
                               site=site, verify_contract=verify_contract, domain=check, rule_counts=rule_counts)
    profile.selected_callers = M.clone(profile.selected_callers, selected_member=LONG.caller_entry)
    profile._members = M.clone(M._members, PROFILE=SimpleNamespace(domain=check),
                               member_layout=profile.member_layout,
                               V=SimpleNamespace(C=C, I=C.I, semantics=profile.semantics))
    preflight, render = profile.preflight, profile.render

    def with_boxing(sources, namespace, selection, requests, host_mirrors, *, prefix):
        proof = preflight(sources, namespace, selection, requests, host_mirrors, prefix=prefix)
        for plan, row in zip(proof['contracts'], proof['original_targets'], strict=True):
            if plan['rule'] == STATIC.RULE:
                row['original_targets'].append(LONG.selected_box(plan, selection))
        return proof

    def lower(records, sources, failure_symbol, selection, available_symbols, *, prefix, prior):
        for record in records:
            plan = record['contract']
            if plan['rule'] == STATIC.RULE:
                LONG.selected_box(plan, selection, available_symbols)
        return render(records, sources, failure_symbol, selection, available_symbols, prefix=prefix, prior=prior)

    profile.preflight, profile.render = with_boxing, lower
    return profile


PROFILE = _compose()
propose, namespace, render, members = PROFILE.propose, PROFILE.namespace, PROFILE.render, PROFILE.members
project_units = M.clone(CAPTURED.RETAINED.project_units,
                        _producer=M.clone(CAPTURED.RETAINED._producer, MIXED=PROFILE))


def partition(frontiers, methods, factories):
    """Separate verified factory inputs from other unresolved dependencies.

    A staged symbol is still unavailable at link time. Bind it to both the
    recompiled original instruction and the verified generated class identity.
    """
    by_uid = {m['UID']: m for m in methods}
    require(len(by_uid) == len(methods), 'Duplicate original caller')
    pending = {}
    seen = set()
    for factory in factories:
        plan = factory['contract']
        check(plan)
        label = plan['binding_label']
        require(not factory['installed'] and not factory['observed'] and not plan['captures']
                and label not in pending, 'Expected distinct uninstalled static factories')
        blob = STATIC.generated_class(plan)
        STATIC.semantics(blob, plan)
        require(len(blob) == factory['generated_size'] and sha256(blob).hexdigest() == factory['generated_sha256'],
                'Generated factory changed')
        occurrence, = STATIC.instructions(plan)
        uid, pc = occurrence['method'], occurrence['pc']
        require(uid in by_uid, 'Factory caller is absent from original replay')
        m = by_uid[uid]
        cp = plan['constant']
        code = bytes.fromhex(m['Code_hex'])
        require(m['Class'] == plan['host']['class_id'] and m['Class_SHA256'] == plan['host']['origin']['sha256']
                and m['Code_SHA256'] == sha256(code).hexdigest() == occurrence['code_sha256']
                and (m['name'], m['descriptor']) == (occurrence['name'], occurrence['descriptor'])
                and label == f"boom_batch_call_{m['Class']}_{cp}_186"
                and any(op['pc'] == pc and op['opcode'] == 186 and op['operand']['Constant'] == cp
                        for op in C.I.stream(code)) and code[pc+3:pc+5] == bytes(2),
                'Recompiled original factory instruction changed')
        bsm = plan['bootstrap']
        binding = dict(label=label, kind='invokedynamic', caller_class=m['Class'], caller_method=uid,
                       constant=cp, opcode=186, resolved_method=None, descriptor=plan['factory_descriptor'],
                       implemented=False, protocol=bsm['owner'] + '.' + bsm['name'] + bsm['descriptor'])
        require([row for row in m['bindings'] if row['label'] == label] == [binding],
                'Expected the exact unresolved factory binding')
        pending[label] = (m, binding, factory['generated_sha256'])
    staged, remaining = [], []
    for row in frontiers:
        label = row['symbol']
        require(label not in seen, 'Duplicate frontier')
        seen.add(label)
        if label not in pending:
            remaining.append(row)
            continue
        m, binding, digest = pending.pop(label)
        require(row['kind'] == 'invokedynamic' and row['binding'] == binding
                and row['source_sha256'] == m['Class_SHA256'] and row['class_id'] == m['Class'],
                'Different original factory frontier')
        staged.append(dict(frontier=row, generated_sha256=digest, required_symbol=label))
    require(not pending, 'Missing factory frontier')
    return dict(staged=staged, remaining=remaining, link_ready=False)
