"""Generate per-class invokeBasic bindings from a qualified MH or BMH program."""
import importlib.util
from pathlib import Path


def _support(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TYPES = _support('derived-lambdaform-bound-typed-support-source')
LONG = _support('derived-lambdaform-reference-long-support-source')
require = TYPES.require


def plan(proof, caller, definition_source):
    """Group repeated bytecode uses by constant, keeping the original execution order."""
    declaration = proof['invoke_declaration']
    require(proof['verified'] and declaration == dict(holder=4941, declared_slot=4, declaration_uid=46746),
            'Expected the original MethodHandle.invokeBasic declaration')
    require(type(caller) is int and 0 < caller < 1 << 32, 'Expected a reserved runtime class')
    shape = proof['entry_shape']
    types = LONG if proof.get('schema') == LONG.F.SCHEMA else TYPES
    if types is LONG:
        require(proof.get('raw_class_name') == LONG.F.BASE.OWNER
                and proof.get('category2_slots_source_checked') is True
                and proof.get('long_values_are_GC_references') is False,
                'Original long MH source and verified reference maps required')
    bound_long = proof.get('schema') == TYPES.F.LONG_ARGUMENT_SCHEMA
    if bound_long:
        require(proof.get('raw_class_name') == TYPES.F.BOUND
                and 'J' in shape['parameter_descriptors'] and TYPES.F.schema_for(shape) == proof['schema']
                and proof.get('category2_slots_source_checked') is True
                and proof.get('long_values_are_GC_references') is False
                and shape.get('category2_TOP_loads_forbidden') is True,
                'Original BMH long arguments require exact source and local maps')
        types = LONG
    occurrences = {}
    pcs = []
    for op in shape['program']:
        if op['opcode'] != 182:
            continue
        pc = op['pc']
        cp = op['operand']['Constant']
        require(type(pc) is int and 0 <= pc < 65535 and (not pcs or pcs[-1] < pc)
                and type(cp) is int and 0 < cp < 65535, 'Invalid invokeBasic instruction position or constant')
        pcs.append(pc)
        occurrences.setdefault(cp, []).append(pc)
    sites = {row['constant']: row for row in shape['invoke_sites']}
    require(pcs and pcs == shape['invoke_PCs'] and len(sites) == len(shape['invoke_sites'])
            and sites.keys() == occurrences.keys(), 'Incomplete or duplicate invokeBasic sites')
    result = []
    for cp, positions in occurrences.items():
        source = sites[cp]
        require(source['invoke_PCs'] == positions, 'Instruction and signature positions disagree')
        descriptor = source['invocation_descriptor']
        if types is TYPES:
            require(not TYPES.F.has_long_argument(descriptor), 'Long arguments require a verified long profile')
        args = types.argument_types(descriptor, allow_zero_user=True)
        label = f'boom_derived_basic_{caller}_{cp}'
        witness = dict(declaration_uid=declaration['declaration_uid'], invocation_descriptor=descriptor,
                       source_opcode=182, source_callsite_mode=2, label=label, original_declaration=declaration,
                       original_source=definition_source, source_PC_occurrences=positions)
        binding = dict(kind='SignaturePolymorphic', constant=cp, label=label, **declaration)
        site = dict(constant=cp, label=label, mode=2, source_opcode=182,
                    user_parameter_type_ids=args, user_argument_count=len(args),
                    raw_parameter_type_ids=[declaration['holder'], *args], raw_argument_count=len(args) + 1,
                    return_type_id=types.return_type_id(descriptor), caller_type_id=caller,
                    original_declaration_uid=declaration['declaration_uid'], invocation_descriptor=descriptor,
                    occurrences=[dict(method_ordinal=0, PC=pc, opcode=182) for pc in positions],
                    entry_point='boom_mhn_invoke_exact_external')
        result.append((witness, binding, site))
    return result
