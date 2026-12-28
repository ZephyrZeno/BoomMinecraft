"""Same-runtime-package REF5 Lambda source and bounded discovery.

Old public/private APIs stay unchanged. A private new function version retains
the existing instance adaptation/SAM/annotation/loader checks and class writer,
but accepts concrete package-access members and bound public methods on
package-private classes from the same original loader, package and module.
No direct-body substitution, source selection, assembly or VM execution.
"""
import argparse
import ast
import copy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import re
import tomllib
import zipfile


def installed_root():
    for path in Path(__file__).resolve().parents:
        cargo = path / 'Cargo.toml'
        if cargo.is_file() and (path / 'scripts/normal-lambda-instance-source.py').is_file():
            with cargo.open('rb') as stream:
                if tomllib.load(stream).get('package', {}).get('name') == 'boom-minecraft':
                    return path
    raise ValueError('Installed compiler source root unavailable')


ROOT = installed_root()
_spec = importlib.util.spec_from_file_location('original_public_instance_source_for_package_rule',
    ROOT / 'scripts/normal-lambda-instance-source.py')
BASE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BASE)
C, S, I, P = BASE.C, BASE.S, BASE.I, BASE.P
require = BASE.require
Sources = C.Sources
RULE = 'normal-lambda-same-runtime-package-instance-reference-v1'
BOUND_OWNER_RULE = 'normal-lambda-bound-package-owner-v1'
POLICY = dict(BASE.POLICY, public_own_declared_targets_only=False,
    implementation_handle_kinds=[5], nonpublic_nonprivate_concrete_Java_targets=True,
    exact_runtime_package_loader_module_required=True,
    same_named_package_in_different_loader_or_module=False,
    private_special_or_constructor_handles=False, direct_nonfinal_target_call=False,
    ordinary_virtual_dispatch_only=True)


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def runtime_package_access(sources, host, target):
    require(host['origin']['loader'] == target['origin']['loader'], 'runtime_package_loader_differs')
    package = host['name'].rpartition('/')[0]
    require(package == target['name'].rpartition('/')[0], 'runtime_package_name_differs')
    if not hasattr(sources, '_original_package_mirror_rows'):
        ref = sources.summary['class_literals']['index']
        path = S.checked(ref)
        if 'sha1' in ref['digest']:
            with path.open('rb') as stream:
                require(hashlib.file_digest(stream, 'sha1').hexdigest() == ref['digest']['sha1'], 'original_module_index_SHA1_differs')
        rows = {}
        with zipfile.ZipFile(path) as archive:
            for line in archive.open('types.jsonl'):
                row = json.loads(line)
                require(row['type_id'] not in rows, 'duplicate_original_Class_module_record')
                rows[row['type_id']] = row
        sources._original_package_mirror_rows = rows
    records = sources._original_package_mirror_rows
    require(host['id'] in records and target['id'] in records, 'original_Class_module_identity_unavailable')
    a, b = records[host['id']], records[target['id']]
    keys = sources.summary['class_literals']['loader_keys']
    require(len(set(keys)) == len(keys), 'ambiguous_original_loader_namespace')
    for cls, row in ((host, a), (target, b)):
        require(0 <= row['loader'] < len(keys) and keys[row['loader']] == cls['origin']['loader'], 'original_Class_loader_identity_differs')
        require(row['major'] == cls['origin']['java_class_major'] and row['raw_access'] == cls['access'], 'original_Class_module_index_declaration_differs')
        require(type(row['module']) is int and 0 <= row['module'] < 0xffffffff, 'original_Class_module_identity_unavailable')
    require((a['loader'], a['module']) == (b['loader'], b['module']), 'runtime_package_module_identity_differs')
    return dict(mode='same_original_runtime_package', package=package,
        original_loader=host['origin']['loader'], loader_key=a['loader'], original_module_id=a['module'],
        host_Class_module_record=a, declaring_Class_module_record=b,
        original_Class_module_index=sources.summary['class_literals']['index'],
        generated_package_and_module_inherited_from_host=True,
        classpath_unnamed_inferred_from_archive_name=False,
        custom_dynamic_loader_or_module_redefinition_proved=False)


def bound_public_member(owner_access, member_access):
    """The method is public but its declaring class requires package access."""
    return not owner_access & 0x201 and member_access & 0x50f == 1


def _compile_rule(*, shared=False, bound_owner=False):
    original = inspect.getsource(BASE.instance_site)
    rule = SHARED_RULE if shared else RULE
    target = ("require(not target_member['access']&(1|2|8|0x500) and target_member.get('code_sha256'),\n"
              "        'nonpublic_nonprivate_concrete_Java_instance_target_required')")
    proof = 'nonpublic_nonprivate_instance_with_equal_runtime_package_loader_and_module'
    if bound_owner:
        require(not shared, 'Expected a single bound factory instruction')
        rule = BOUND_OWNER_RULE
        target = ("require(captures and bound_public_member(target_cls['access'],target_member['access'])\n"
                  "        and target_member.get('code_sha256'),'bound_public_method_on_package_class_required')")
        proof = 'bound_public_instance_with_package_owner_loader_and_module'
    edits = [
        ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
         "require(implementation['reference_kind']==5,'same_runtime_package_REF5_required')"),
        ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n        'public_original_declared_instance_target_required')",
         target),
        ('module_access=public_module_access(sources,cls,target_cls)',
         'module_access=runtime_package_access(sources,cls,target_cls)'),
        ("access_proof='public_declared_instance_member_with_original_module_and_loader_identity'",
         f"access_proof='{proof}'"),
    ]
    if shared:
        edits.extend([
            ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
             "require(len(occurrences)>1,'multiple_original_instructions_required')"),
            ('source_instruction=occurrences[0],binding_label=',
             'source_instruction=occurrences[0],source_instructions=occurrences,binding_label='),
        ])
    changed = original
    for before, after in edits:
        require(changed.count(before) == 1, 'original_instance_source_boundary_changed')
        changed = changed.replace(before, after, 1)
    inverse = changed
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, 'instance_source_inverse_boundary_changed')
        inverse = inverse.replace(after, before, 1)
    require(inverse == original and ast.dump(ast.parse(inverse), include_attributes=False) ==
        ast.dump(ast.parse(original), include_attributes=False), 'whole_original_instance_function_inverse_differs')
    namespace = dict(BASE.__dict__, RULE=rule, POLICY=POLICY, runtime_package_access=runtime_package_access,
                     bound_public_member=bound_public_member)
    exec(compile(changed, str(Path(__file__).resolve()), 'exec'), namespace)
    proof = dict(original_public_API=artifact(BASE.__file__), new_API=artifact(__file__),
        original_function_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        new_function_SHA256=hashlib.sha256(changed.encode()).hexdigest(),
        original_function_entire_source_and_AST_inverse=True,
        edits=[dict(before=a, after=b) for a, b in edits],
        original_module_globals_modified=False,
        original_target_annotations_and_CallerSensitive_polymorphic_rejections_preserved=True,
        original_reference_adaptation_receiver_and_return_rules_preserved=True,
        ordinary_virtual_semantics_preserved=True)
    return namespace['instance_site'], proof


SHARED_RULE = 'normal-lambda-shared-cp-package-instance-reference-v1'
_SITE, SOURCE_INVERSE = _compile_rule()
_SHARED_SITE, SHARED_SOURCE_INVERSE = _compile_rule(shared=True)
_BOUND_SITE, BOUND_SOURCE_INVERSE = _compile_rule(bound_owner=True)


def shared_site(sources, host, constant):
    """Use one virtual factory for all bytecode occurrences of a shared constant."""
    return _SHARED_SITE(sources, host, constant)


def site(sources, host, constant):
    return _SITE(sources, host, constant)


def bound_site(sources, host, constant):
    plan = _BOUND_SITE(sources, host, constant)
    interface = sources.classes[plan['interface']['class_id']]
    if not interface['access'] & 1:
        # Nonpublic SAM types also have to be accessible to the generated class.
        plan['interface_package_access'] = runtime_package_access(sources, host, interface)
    return plan


def generated_class(plan):
    require(plan['rule'] in (RULE, SHARED_RULE, BOUND_OWNER_RULE) and plan['implementation']['reference_kind'] == 5,
        'exact_runtime_package_instance_plan_required')
    return BASE.generated_class(plan)


def _selections(path, needed):
    selected, section, block, ident = {}, False, None, None
    with Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if line.startswith('  "selected_methods": {'):
                section = True
                continue
            if not section:
                continue
            if line.startswith('  },'):
                break
            if block is not None:
                block += line
                if line.startswith('    }'):
                    selected[ident] = json.loads('{' + block.rstrip().rstrip(',') + '}')[str(ident)]
                    block = None
            else:
                match = re.match(r'    "(\d+)": \{', line)
                if match and int(match[1]) in needed:
                    ident, block = int(match[1]), line
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch', type=Path, required=True)
    parser.add_argument('--plan', type=Path, required=True)
    for key in ('census', 'source', 'source-verification', 'prefix'):
        parser.add_argument('--' + key, type=Path, required=True)
        parser.add_argument('--' + key + '-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'fresh_ignored_output_required')
    inputs = []
    for key in ('census', 'source', 'source_verification', 'prefix'):
        ref = artifact(getattr(args, key))
        require(ref['digest']['sha256'] == getattr(args, key + '_sha256'), 'explicit_input_changed_' + key)
        inputs.append(ref)
    census = json.loads(args.census.read_text(encoding='utf-8'))
    require(isinstance(census, list), 'explicit_original_REF5_REF9_inventory_required')
    prefix = json.loads(args.prefix.read_text(encoding='utf-8'))
    previous = {(g['contract']['host']['class_id'], g['contract']['constant']) for g in prefix['generated']}
    full = json.loads(args.source_verification.read_text(encoding='utf-8'))
    require(full['verified'] and full['closure_manifest_sha256'] == inputs[1]['digest']['sha256'], 'actual_source_fullV_identity_differs')
    exports = set(full['verified_assembly_objects']['parallel_source_proof']['exports'])
    sources = Sources(args.batch, args.plan)
    all_rows, accepted = [], []
    for old in census:
        if old['implementation']['reference_kind'] != 5:
            continue
        row = dict(selector=old['source_selector'], host_class_id=old['host_class_id'], constant=old['constant'],
            historical_census_full_site_rule_not_evaluated=True)
        try:
            host = sources.classes[old['host_class_id']]
            target = sources.lookup(host['origin']['loader'], old['implementation']['owner'])
            require(target is not None, 'original_target_class_unavailable')
            member = BASE.source_member(sources, target, old['implementation']['name'], old['implementation']['descriptor'])
            row['original_member'] = member
            require(not member['access'] & (1 | 2 | 8 | 0x500) and member.get('code_sha256'),
                'outside_nonpublic_nonprivate_concrete_Java_domain')
            runtime_package_access(sources, host, target)
            require((host['id'], old['constant']) not in previous, 'already_in_explicit_prefix')
            contract = site(sources, host, old['constant'])
            blob = generated_class(contract)
            parsed = I.Source(blob)
            require(parsed.name == contract['generated_name'] and len(parsed.methods) == 3,
                'derived_Class_inventory_differs')
            ident = contract['implementation_member']['method']
            row.update(source_rule_accepted=True, contract=contract, actual_Class_bytes=len(blob),
                actual_Class_SHA256=hashlib.sha256(blob).hexdigest(),
                target_method=ident, target_entry='boom_m' + str(ident), target_body='boom_m' + str(ident) + '_body',
                old_exact_dispatch=old['selected_exact_ordinary_dispatch'],
                independent_Class_verifier_executed=False, native_or_runtime_admission=False)
            accepted.append((row, blob))
        except (ValueError, KeyError) as error:
            row.update(source_rule_accepted=False, reason=str(error))
        all_rows.append(row)
    needed = {r['target_method'] for r, _ in accepted}
    needed.update(r['contract']['source_instruction']['method'] for r, _ in accepted)
    needed.update(r['contract']['bootstrap_member']['method'] for r, _ in accepted)
    selection = _selections(args.source, needed)
    ready, deferred, dispatch = [], [], {}
    for row, blob in accepted:
        contract = row['contract']
        facts = []
        for role, member in [('implementation', contract['implementation_member']), ('bootstrap', contract['bootstrap_member'])]:
            ident = member['method']
            chosen = selection.get(ident)
            fact = dict(role=role, method=ident, selected=chosen is not None,
                entry_provided='boom_m' + str(ident) in exports, body_provided='boom_m' + str(ident) + '_body' in exports)
            if chosen is not None:
                require(chosen['code_sha256'] == member['code_sha256'], 'current_selected_Code_changed')
            facts.append(fact)
        caller = selection.get(contract['source_instruction']['method'])
        require(caller is not None and caller['code_sha256'] == contract['source_instruction']['code_sha256'], 'current_original_caller_Code_unavailable')
        row['current_source_dependencies'] = facts
        row['source_dependencies_ready'] = all(f['selected'] and f['entry_provided'] and f['body_provided'] for f in facts)
        if row['source_dependencies_ready']:
            ready.append(row['selector'])
            if not row['old_exact_dispatch']:
                dispatch.setdefault(row['target_method'], []).append(row['selector'])
        else:
            deferred.append(row['selector'])
    for ref in inputs:
        require(artifact(ref['path']) == ref, 'source_input_changed_during_discovery')
    output.mkdir(parents=True, exist_ok=False)
    for row, blob in accepted:
        destination = output / ('Class-' + str(row['host_class_id']) + '-' + str(row['constant']) + '.class')
        destination.write_bytes(blob)
        row['actual_Class'] = artifact(destination)
    results = dict(rule=RULE, policy=POLICY, inputs=inputs, source_API=artifact(__file__), source_inverse=SOURCE_INVERSE,
        class_module_index=sources.summary['class_literals']['index'],
        original_REF5_evaluated=len(all_rows), source_rule_accepted=len(accepted), source_Code_ready=len(ready),
        source_Code_deferred=len(deferred), existing_dispatch_ready=sum(bool(r['old_exact_dispatch']) for r, _ in accepted if r['source_dependencies_ready']),
        new_virtual_dispatch_targets=[dict(method=k, selectors=v, proposed_symbol='boom_generated_virtual_dispatch_' + str(k)) for k, v in sorted(dispatch.items())],
        ready_selectors=ready, missing_Code_selectors=deferred, sites=all_rows,
        prefix_records_and_IDs_modified=False, new_IDs_allocated=False,
        SourceV_ML64_LINK_Java_VM_or_Main_executed=False)
    for name, value in [('discovery.json', results), ('requests.json', ready)]:
        with (output / name).open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: results[k] for k in ('original_REF5_evaluated', 'source_rule_accepted', 'source_Code_ready',
        'source_Code_deferred', 'existing_dispatch_ready', 'new_virtual_dispatch_targets')} | {'discovery': artifact(output / 'discovery.json')}))


if __name__ == '__main__':
    main()
