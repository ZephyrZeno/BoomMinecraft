"""Recover a private receiver-bound Supplier from a real invokedynamic stop.

The factory is the observed operation. Its implementation is a dependency,
which must run only when the generated Supplier.get is invoked.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
LAMBDA = _load('original-entry-lambda-batch')
PRIVATE = _load('normal-lambda-private-own-source')
CODE = ENTRY.DIAG.CODE
require = ENTRY.require
SUPPLIER = 'java/util/function/Supplier'


def project(sources, selection, uid, pc):
    """Identify the caller from selected Code and the target from its bootstrap handle."""
    selected = selection['selected_methods']
    require(str(uid) in selected and not selection['dispatch_rows_pruned'], 'Expected a selected caller')
    host = sources.classes[selected[str(uid)]['class_id']]
    require(host['method_ids'].count(uid) == 1, 'Ambiguous factory caller')
    caller, _, body = CODE._method(sources, host, host['method_ids'].index(uid), selected)
    require(body is not None, 'Expected caller Code')
    ops = [op for op in CODE.IR.stream(body['bytes']) if op['pc'] == pc and op['opcode'] == 186]
    require(len(ops) == 1, 'Expected invokedynamic at the reported position')
    op = ops[0]
    cp = op['operand']['Constant']
    require(body['bytes'][pc:op['next']] == b'\xba' + cp.to_bytes(2, 'big') + bytes(2),
            'Malformed invokedynamic instruction')
    contract = PRIVATE.private_site(sources, host, cp)
    receiver = 'L' + host['name'] + ';'
    label = f"boom_batch_call_{host['id']}_{cp}_186"
    require(contract['binding_label'] == label and contract['source_instruction'] == dict(
        method=uid, name=caller['name'], descriptor=caller['descriptor'], pc=pc, code_sha256=caller['Code_SHA256']),
        'Factory does not match the original instruction')
    require(contract['interface']['name'] == SUPPLIER and contract['sam_name'] == 'get'
            and contract['sam_descriptor'] == '()Ljava/lang/Object;' and contract['captures'] == [receiver]
            and contract['factory_descriptor'] == f'({receiver})L{SUPPLIER};'
            and contract['capture_layout'] == PRIVATE.capture_layout([receiver]),
            'Expected one captured receiver and a no-argument Supplier.get')
    member = contract['implementation_member']
    target = member['method']
    require(host['method_ids'].count(target) == 1, 'Ambiguous private implementation')
    original, _, code = CODE._method(sources, host, host['method_ids'].index(target), selected)
    require(code and original['access'] & 15 == 2 and original['descriptor'].startswith('()')
            and original['Code_SHA256'] == member['code_sha256'] and host['id'] == member['class_id']
            and original['origin']['sha256'] == member['class_sha256'], 'Private implementation differs')
    return dict(caller=dict(original=caller, operation=op), contract=contract, implementation=original)


def resolve(sources, selection, runs, owner, assembly, *, argc=1):
    """Bind independent ABI reports to the same uninstalled factory in one image."""
    baseline, receipts = None, {}
    for tag, receipt, obs, report in ENTRY._entries(runs, 86, argc):
        fields = ENTRY.DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == obs['main_source_row'] == obs['first_diagnostic_row'],
                'Different process and Main diagnostics')
        identity = obs['actual_build'], obs['actual_PE'], fields
        if baseline is None:
            baseline = identity
            execution = obs['execution']
            first = receipt
        require(identity == baseline, 'Conflicting programs or factory stops')
        receipts[tag] = receipt
    require(baseline is not None, 'Missing actual factory observation')
    build, pe, fields = baseline
    context = fields['context']
    plan = project(sources, selection, context['UID'], context['PC'])
    contract = plan['contract']
    label = contract['binding_label']
    labels = {label: [plan['caller']['original']['ClassID'], context['UID'], contract['constant']]}
    diagnostic = LAMBDA._diagnostics(assembly, owner, labels)[label]
    require(diagnostic['row'] == fields['main'], 'Expected the reported factory row')
    return dict(plan, verified=True, actual_build=build, actual_PE=pe, actual_execution=execution,
                actual_observation=first, original_Context=context, diagnostic=diagnostic, routing=fields,
                corroboration=receipts, target=None, next_is_original_Java_Code_gap=False,
                next_source_kind='original-captured-supplier-factory', implementation_observed=False,
                factory_installed=False, full_game_ready=False)


def generate(contract):
    """Reparse the candidate and check the field and get() call before handing it to the compiler."""
    blob = PRIVATE.generated_class(contract)
    cls = CODE.IR.Source(blob)
    captured, = contract['captures']
    require(cls.name == contract['generated_name'] and cls.interfaces == [SUPPLIER]
            and [(f['name'], f['descriptor'], f['access']) for f in cls.fields] == [('c0', captured, 0x1012)]
            and [(m['name'], m['descriptor']) for m in cls.methods] == [
                ('<init>', f'({captured})V'), ('$capture', contract['factory_descriptor']),
                ('get', contract['sam_descriptor'])], 'Generated Supplier shape differs')
    ops = list(CODE.IR.stream(cls.code(cls.methods[2])['bytes']))
    require([op['opcode'] for op in ops] == [42, 180, 182, 176], 'Unexpected Supplier.get body')
    field, call = [cls.member(op['operand']['Constant']) for op in ops[1:3]]
    member = contract['implementation_member']
    require(field == dict(owner=cls.name, name='c0', descriptor=captured)
            and call == dict(owner=member['owner'], name=member['name'], descriptor=member['descriptor'],
                             interface=False), 'Wrong receiver or private target')
    return blob, dict(name=cls.name, sha256=sha256(blob).hexdigest(), size=len(blob),
                      methods=[dict(name=m['name'], descriptor=m['descriptor'],
                                    Code_length=len(cls.code(m)['bytes'])) for m in cls.methods],
                      installed=False, executed=False)
