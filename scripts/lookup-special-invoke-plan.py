"""Prepare linkToSpecial calls for the offline hidden-class emitter."""
import ctypes as C
import importlib.util
from pathlib import Path
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('dmh_plan_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SIG = load('method-handle-sigpoly-call-source')
KEY = load('method-handle-link-special-double-source')
require = KEY.require


def normal_bindings(io, context, proof, originals):
    """Both ordinary Java helpers must have their original entry and body in this image."""
    selection = io.read(context['selection_ref'])
    bindings = []
    for key, constant, uid in (('internal_member', 'internal_constant', 45855),
                               ('classdata_member', 'classdata_constant', 47111)):
        member = proof[key]
        ref = originals['normal_sources'][key]
        source = io.read(ref)
        methods = (f'boom_m{uid}', f'boom_m{uid}_body')
        expected = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                        code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
        require(source['actual_parent'] == context['actual_parent_ref']
                and source['source_closure'] == context['selection_ref']
                and source['original_member'] == member and source['method_uid'] == member['method'] == uid
                and source['normal_entry_provided'] and source['normal_body_provided']
                and source['code_sha256'] == member['code_sha256']
                and selection['selected_methods'].get(str(uid)) == expected
                and all(name in selection['selected_function_sha256'] for name in methods)
                and source['compiled_original_functions'] == {
                    name: selection['selected_function_sha256'][name] for name in methods},
                'Expected both original DMH helper functions in the selected program')
        bindings.append(dict(kind='NormalStatic', constant=proof[constant], holder=member['class_id'],
                             declared_slot=member['declared_slot'], method_uid=uid,
                             code_sha256=member['code_sha256'], source_proof=ref))
    return bindings


def canonicalizer(io, context, pool, sorts, inputs):
    """Use the same assembly implementation as the selected runtime, in the compiler process."""
    machine = context['basic_signature_machine']
    record = io.read(machine)
    unit = record['unit']
    obj = io.checked(unit['object'])
    require(record['verified'] and record['complete_COFF_equal'] and record['complete_PE_byte_equal']
            and unit['role'] == 'mhn-intrinsic-basic-signature-kernel'
            and sum(ref['digest'] == unit['object']['digest'] and io.checked(ref).samefile(obj)
                    for ref in context['objects']) == 1, 'Expected the selected ASM signature implementation')
    inputs.extend([machine, record['actual_image'], unit['assembly'], unit['object']])
    native = C.WinDLL(str(io.checked(record['actual_image']))).boom_mhn_basic_signature
    native.argtypes, native.restype = [C.c_void_p] * 3 + [C.c_uint64], C.c_uint32
    require(len(sorts) == pool['type_capacity'] and pool['maximum_parameter_slots'] == 255,
            'Wrong canonical type table')
    table = C.create_string_buffer(sorts)
    ids = pool['canonical_type_ids']
    types = [ids[k] for k in ('Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV')]
    generation = pool['source_epoch'], pool['namespace_token']
    header = C.create_string_buffer(struct.pack('<4I3Q14I4Q', 0x43505342, 1, 128, len(sorts),
        *generation, C.addressof(table), len(sorts), 255, *types, 0, 0, 0, 0))

    def packet(kind, parameters, result):
        require(kind == 3 and 2 <= len(parameters) <= 32, 'Expected a static special call')
        args = (C.c_uint32 * len(parameters))(*parameters)
        request = C.create_string_buffer(struct.pack('<6I5Q', 0x4e495342, 1, 64, kind, len(parameters),
            result, *generation, C.addressof(args), C.sizeof(args), 0))
        output = C.create_string_buffer(b'\xa5' * 1120, 1120)
        before = [bytes(v) for v in (table, header, args, request)]
        status = native(C.addressof(header), C.addressof(request), C.addressof(output) + 16, 1088)
        size = 64 + 4 * len(parameters)
        require(status == 0 and before == [bytes(v) for v in (table, header, args, request)]
                and output[:16] == b'\xa5' * 16 and output[16+size:] == b'\xa5' * (1104-size),
                'ASM signature generation failed or modified memory outside the packet')
        return output[16:16+size]

    return packet


class SpecialPlan:
    def __init__(self, io, context, reader, prep, proof, originals, inputs):
        self.io, self.reader, self.prep, self.proof = io, reader, prep, proof
        decl = proof['special_declaration']
        require(reader.wide_proof(proof) and proof['signature_kind'] == 3
                and (decl['holder'], decl['declared_slot'], decl['declaration_uid'], decl['Code'])
                == (4941, 7, 46749, None), 'Expected the original linkToSpecial declaration')
        self.normal = normal_bindings(io, context, proof, originals)
        self.pool = io.read(prep['new_BSPC'])
        self.sorts = io.checked(self.pool['type_sort_table']).read_bytes()
        self.packet = canonicalizer(io, context, self.pool, self.sorts, inputs)
        self.handle = originals['types']['4941']
        self.raw_handle = io.checked(self.handle['class_file']).read_bytes()
        self.blob = io.checked(proof['class_file']).read_bytes()
        self.raw = reader.C.I.Source(self.blob)
        require(self.raw.name == 'java/lang/invoke/LambdaForm$DMH'
                and reader.entry_shape(self.raw) == proof['entry_shape'], 'Special bytecode differs')
        inputs.extend([prep['new_BSPC'], self.pool['type_sort_table'], *originals['normal_sources'].values(),
                       io.artifact(__file__), io.artifact(SIG.__file__), io.artifact(KEY.__file__),
                       io.artifact(KEY.S.__file__)])

    def resolve(self, loader, descriptor):
        require(loader == 'bootstrap', 'Expected bootstrap types')
        names = {self.reader.OBJECT: 'Object', self.reader.MEMBER: 'MemberName',
                 'I': 'I', 'J': 'J', 'D': 'D', 'V': 'V'}
        require(descriptor in names, 'Unknown special call type')
        return self.pool['canonical_type_ids'][names[descriptor]]

    def bindings(self, folder, ordinal, row, literals):
        proof, reader = self.proof, self.reader
        typ, cp = row['type_id'], proof['special_constant']
        digest = proof['class_file']['digest']['sha256']
        caller = dict(id=typ, name=self.raw.name, access=self.raw.access, method_ids=[m['id'] for m in row['methods']],
                      origin=dict(loader='bootstrap', source_id='jdk:java.base:generated-LambdaForm',
                                  sha256=digest, generated=True))
        selected = {str(m['id']): dict(class_id=typ, name=m['name'], descriptor=m['descriptor'],
                                       source_sha256=digest, code_sha256=m['code_sha256']) for m in row['methods']}
        shape = proof['entry_shape']
        project = (KEY.project_long_site if 'J' in shape['raw_argument_descriptors']
                   or shape['entry_result_descriptor'] == 'J' else KEY.project_site)
        models = [project(caller, self.blob, self.handle['original_class'], self.raw_handle, cp, 184, selected,
                          self.pool, self.sorts, sigpoly_api=SIG, ir_api=reader.C.I, frame_api=reader.F,
                          split_descriptor=reader.C.P.signature, resolve_type=self.resolve,
                          canonicalize=self.packet) for _ in range(2)]
        model = models[0]
        require(models[1] == model and model['descriptor'] == shape['target_descriptor']
                and model['original_selected_uses'][0]['PCs'] == [shape['special_PC']],
                'Special signature or original instruction location differs')
        key = self.io.save(folder / f'key-{ordinal}.json', model)
        ids, label, pc = model['full_parameter_type_IDs'], model['label'], shape['special_PC']
        source = self.io.save(folder / f'special-{ordinal}-{cp}.json', dict(
            declaration_uid=46749, invocation_descriptor=model['descriptor'], source_opcode=184,
            source_signature_kind=3, entry_point=KEY.HANDLER, label=label,
            original_declaration=proof['special_declaration'], definition_source=self.prep['definition_source'],
            original_dependencies=self.prep['original_bindings'], raw_argument_type_ids=ids,
            source_PC_occurrences=[pc], ordinary_native_Code0_body_is_not_fabricated=True))
        binding = dict(kind='StaticSpecialSignaturePolymorphic', constant=cp, holder=4941,
                       declared_slot=7, declaration_uid=46749, label=label, source_proof=source)
        site = dict(constant=cp, label=label, signature_kind=3, source_opcode=184, user_parameter_type_ids=ids[:-1],
                    user_argument_count=len(ids)-1, raw_parameter_type_ids=ids, raw_argument_count=len(ids),
                    return_type_id=model['full_return_type_ID'], caller_type_id=typ, original_declaration_uid=46749,
                    invocation_descriptor=model['descriptor'], occurrences=[dict(method_ordinal=0, PC=pc, opcode=184)],
                    entry_point=KEY.HANDLER, key_model=model, key_symbol=model['key_symbol'], key_source=key)
        return [*literals, *self.normal, binding], [site]
