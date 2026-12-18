"""Resolve a linked class-initialization stop before requesting original Java bodies.

A service lookup can fail while the game entry class itself is initializing.
The surviving Java frame may belong to the logger or reflection machinery.
Use the physical diagnostic and class state, never that frame, as the target.
"""
import importlib.util
from pathlib import Path
import re
import struct


def load(name):
    spec = importlib.util.spec_from_file_location(
        'initializer_entry_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


INIT = load('original-initializer-stop-source')
ROUTE = load('original-entry-stop-routing')
REPLAY = load('original-entry-replay')
require = INIT.require
POOL = 'boom_diagnostic_pool'
ROWS = 'boom_diagnostic_rows'
STOP = 'boom_diagnostic_stop_context'


def _linked_row(image, symbols, number):
    """Follow the indexed Row48 and the two RIP-relative loads in the actual stub."""
    def address(key):
        value = symbols.get(key)
        require(type(value) is int and value > 0, 'Missing linked symbol ' + key)
        return value

    pool = address(POOL)
    magic, abi, pending, count, start, stride, context = struct.unpack(
        '<4IQ2I', image.at(pool, 32))
    require((magic, abi, pending, stride, context) == (0x44535450, 1, 0, 48, 32)
            and start == image.base + address(ROWS) and 1 <= number <= count,
            'Invalid diagnostic pool or row index')
    pos = address(ROWS) + (number - 1) * stride
    require(not image.virtual_section(pos, stride)['flags'] & 0xa0000000,
            'Expected read-only diagnostic metadata')
    words = list(struct.unpack('<6I', image.at(pos, 24)))
    cid = words[2]
    require(words == [number, 5, cid, 0, 0, 0], 'Not a class initializer diagnostic')
    name = f'boom_batch_initialize_{cid}'
    entry = address(name)
    require(image.virtual_section(entry, 19)['flags'] & 0x20000000
            and image.virtual_section(address(STOP), 1)['flags'] & 0x20000000,
            'Non-executable diagnostic entry')
    code = image.at(entry, 19)
    for offset, opcode, target in ((0, b'\x48\x8d\x15', pos), (7, b'\x4c\x8d\x05', pool),
                                   (14, b'\xe9', address(STOP))):
        end = offset + len(opcode)
        require(code[offset:end] == opcode and entry + end + 4 + struct.unpack_from('<i', code, end)[0] == target,
                'Initializer stub target differs')
    return dict(row=number, DWORDs=words, canonical_symbol=name, entry_RVA=entry, row_RVA=pos)


def resolve(report, observation, receipt, build, owner, assembly, image, symbols):
    """Resolve a single, non-dropped stop in the original development entry."""
    rows = ROUTE.rows(report)
    progress = ROUTE.progress(report, observation['heap'], 1)
    context = rows['context']
    require(progress['System_stages'] == [1, 1, 1] and not progress['main_returned']
            and all(observation[k] == progress[k] for k in ('System_stages', 'Main_stages',
                                                            'main_called', 'main_returned'))
            and progress['main_context'] == progress['process_context'] == context == observation['original_Context']
            and observation['process_exit'] == observation['heap']['exit_before_reports'] == 86
            and observation['natural_termination'] and not observation['timed_out'],
            'Entry report does not match the observed initialization stop')
    require(not rows['distinct'] and rows['main'] == observation['main_source_row']
            == observation['first_diagnostic_row'] and not observation['context_row_drops'],
            'Independent or dropped diagnostics require separate routing')
    number = rows['main']
    diag = _linked_row(image, symbols, number)
    matches = re.findall(rf'^boom_diagnostic_row{number} DWORD [0-9,]+\n QWORD ([^\n]+)\n', assembly, re.M)
    stubs = [m[0] for m in INIT.DIAG.STUB.finditer(assembly) if int(m[2]) == number]
    require(len(matches) == len(stubs) == 1, 'Missing or duplicate source diagnostic')
    diag.update(pointers=matches[0], canonical_stop=stubs[0],
                actual_owner={k: owner[k] for k in ('role', 'assembly', 'object')})
    stop = dict(verified=True, actual_build=observation['actual_build'], actual_PE=observation['actual_PE'],
                actual_execution=observation['execution'], actual_observation=receipt, original_Context=context,
                diagnostic=diag, next_source_kind='original-class-initialization', caller=None,
                before_main=not progress['main_called'], next_is_original_Java_Code_gap=False,
                execution_inferred=False, full_game_ready=False)
    stop['target_class'] = INIT.target(stop, observation, build, owner, assembly)
    return stop


def prepare(sources, selection, states, stop):
    """Walk original superclass and interface initialization order before compilation."""
    cid = stop['target_class']
    require(stop['verified'] and not stop['execution_inferred'] and stop['diagnostic']['DWORDs']
            == [stop['diagnostic']['row'], 5, cid, 0, 0, 0]
            and stop['diagnostic']['canonical_symbol'] == f'boom_batch_initialize_{cid}',
            'Different initializer target')
    return INIT.requests(sources, selection, states, cid)


def compile_batch(sources, selection, states, stop, *, compiler, lock, jdk, ir, work,
                  classes, read_class, workers=1):
    """Derive the requests again at compilation time. Results still require runtime admission."""
    plan = prepare(sources, selection, states, stop)
    result = REPLAY._compile_rows(plan['requests'], compiler=compiler, lock=lock, jdk=jdk, ir=ir,
                                  work=work, classes=classes, read_class=read_class, workers=workers)
    return dict(result, initializer_plan=plan)
