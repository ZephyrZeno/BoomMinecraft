"""Run the two verified x64 signature generators as compiler checks on complete typed requests."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, unpack_from
import ctypes as C


spec = spec_from_file_location('signature_native', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, require = B.read, B.checked, B.require

def libraries(proof):
    require(proof['verified'] and proof['complete_packets_from_real_ASM']
            and proof['canaries_and_immutable_inputs_checked'] and not proof['guest_Java_executed'],
            'Unverified signature generator inputs')
    first, second = (read(proof[k + '_machine']) for k in ('ABI1', 'ABI2'))
    require(first['verified'] and second['verified'] and first['complete_COFF_equal']
            and second['complete_fixture_COFF_equal'] and first['complete_PE_byte_equal']
            and second['complete_PE_byte_equal'], 'Unverified x64 signature producers')

    def local(ref):
        path = checked(B.local(ref, B.PAIR.ROOT)).resolve(strict=True)
        require(path.is_relative_to(B.PAIR.ROOT), 'Signature verifier outside project')
        return path

    paths = [local(ref) for ref in (first['actual_image'], second['runtime'], second['actual_image'])]
    require(paths[0] == checked(proof['ABI1_DLL']) and paths[2] == checked(proof['ABI2_DLL'])
            and [p.name for p in paths] == ['basic-signature.dll', 'boom-runtime.dll', 'invoke-basic.dll'],
            'Different compiler-side signature producer')
    dll, runtime, basic = [C.WinDLL(str(path)) for path in paths]
    functions = {1: dll.boom_mhn_basic_signature, 2: basic.boom_mhn_basic_signature_invoke_basic}
    for fn in functions.values():
        fn.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_uint64]
        fn.restype = C.c_uint32
    return functions, (dll, runtime, basic)


def packet(function, model, sorts, abi, kind, arguments, result):
    """Use guarded output and verify all original request bytes after the native call."""
    require(abi in (1, 2) and type(kind) is int and (1 <= kind <= 5 if abi == 1 else kind == 6)
            and len(arguments) <= 255 and model['type_capacity'] == len(sorts)
            and all(type(i) is int and 0 <= i < len(sorts) and sorts[i] for i in (*arguments, result)),
            'Invalid signature request')
    ids = model['canonical_type_ids']
    types = [ids[k] for k in ('Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV')]
    table = C.create_string_buffer(sorts)
    params = (C.c_uint32 * len(arguments))(*arguments)
    identity = model['source_epoch'], model['namespace_token']
    source = pack('<4I3Q14I4Q', 0x43505342, 1, 128, len(sorts), *identity, C.addressof(table),
                  len(sorts), 255, *types, 0, 0, 0, 0)
    query = pack('<6I5Q', 0x4e495342, abi, 64, kind, len(arguments), result, *identity,
                 C.addressof(params) if arguments else 0, 4 * len(arguments), 0)
    pool, request = C.create_string_buffer(source, 128), C.create_string_buffer(query, 64)
    output = C.create_string_buffer(b'\xa5' * 1120, 1120)
    inputs = table, params, pool, request
    before = tuple(map(bytes, inputs))
    status = function(C.addressof(pool), C.addressof(request), C.addressof(output) + 16, 1088)
    used = unpack_from('<I', output, 28)[0]
    require(status == 0 and before == tuple(map(bytes, inputs)) and 64 <= used <= 1088
            and output[:16] == b'\xa5' * 16 and output[16 + used:] == b'\xa5' * (1104 - used),
            'Signature producer failed or modified input or surrounding bytes')
    data = output[16:16 + used]
    require(data[:8] == pack('<II', 0x4e475342, abi) and data[48:52] == pack('<I', len(sorts)),
            'Unexpected signature header or capacity')
    return data
