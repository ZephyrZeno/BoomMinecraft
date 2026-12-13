"""Bind the isolated dedicated-server launch to the original ASM entry.

The startup compiler can replace the help argument with the ordinary nogui
argument. The JVM-style String array is still constructed by the ASM helper.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import struct


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('server_argv', ROOT / 'scripts/vm-game-entry.py')
GAME = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GAME)
HELPER = ROOT / 'native/entry/game_main.asm.inc'


class _Checks:
    @staticmethod
    def check(condition, message):
        if not condition:
            raise ValueError(message)


require = _Checks.check


def _arguments(model):
    require(model['kind'] == 'original_dedicated_server_main'
            and model['argument_rows_symbol'] == GAME.ARGUMENT_ROWS
            and model['helper_symbol'] == GAME.HELPER, 'Unexpected game entry')
    argv = GAME.arguments_model(['nogui'], _Checks)
    require(model['argv'] == argv, 'Expected the dedicated server nogui argument')
    return argv


def project(previous, model, selection):
    """Change only the single constant argv record in a verified help build."""
    argv = _arguments(model)
    owner = model['owner']
    cid = owner['class_id']
    origin = owner['origin']
    require(type(cid) is int and cid >= 0 and cid == model['class_id']
            and owner['name'] == GAME.OWNER and origin['loader'] == GAME.LOADER
            and origin['source_id'] == 'server/versions/1.21.1/server-1.21.1.jar'
            and not origin.get('generated'), 'Original dedicated-server Main required')
    for key, name, descriptor, access in [('main', 'main', '([Ljava/lang/String;)V', 9),
                                           ('initializer', '<clinit>', '()V', 8)]:
        m = model[key]
        uid = m['method']
        require(type(uid) is int and uid >= 0 and m['symbol'] == f'boom_m{uid}'
                and m['owner'] == GAME.OWNER and m['loader'] == GAME.LOADER
                and m['class_id'] == cid and m['class_sha256'] == origin['sha256']
                and m['source_id'] == origin['source_id']
                and (m['name'], m['descriptor'], m['access']) == (name, descriptor, access)
                and selection['selected_methods'].get(str(uid)) == dict(
                    class_id=cid, name=name, descriptor=descriptor,
                    source_sha256=origin['sha256'], code_sha256=m['code_sha256']),
                'Original Main method binding differs')
    require(model['symbol'] == model['main']['symbol'] and model['method'] == model['main']['method'],
            'Main entry identity differs')
    macros = {'VM_ENTRY_GAME_MAIN': 'EQU 1', 'ORIGINAL_GAME_MAIN': f"TEXTEQU <{model['symbol']}>",
              'GAME_MAIN_CLASS': f'TEXTEQU <boom_class{cid}>', 'GAME_ARGC': 'EQU 1',
              'GAME_ARGV_TEXT_ROWS': f'TEXTEQU <{GAME.ARGUMENT_ROWS}>',
              'GAME_ARGV_ROOT': 'TEXTEQU <boom_vm_thread_root_cells+40>'}
    for name, value in macros.items():
        require(re.findall(rf'(?mi)^[ \t]*{name}\b.*$', previous) == [name + ' ' + value],
                f'Unexpected game macro {name}')
    helper = HELPER.read_text('utf8').strip()
    old = GAME.data({'argv': GAME.arguments_model(['--help'], _Checks)})
    new = GAME.data({'argv': argv})
    require('\r' not in previous and previous.count(old + '\n' + helper) == 1
            and previous.count(helper) == 1 and previous.count(GAME.ARGUMENT_ROWS + ' LABEL') == 1
            and previous.count('boom_game_argv_text_0 LABEL') == 1
            and re.findall(r'(?mi)^[ \t]*call[ \t]+boom_vm_call_game_main\b', previous)
            == [' call boom_vm_call_game_main'], 'Expected one intact game entry with help data')
    candidate = previous.replace(old, new, 1)
    require(candidate.count(new) == 1 and candidate.replace(new, old, 1) == previous,
            'The complete entry must round trip')
    return candidate, dict(argv=argv, main=model['method'], class_id=cid,
                           previous_sha256=hashlib.sha256(previous.encode()).hexdigest(),
                           candidate_sha256=hashlib.sha256(candidate.encode()).hexdigest(),
                           helper_sha256=hashlib.sha256(helper.encode()).hexdigest(),
                           full_game_ready=False)


def verify_linked(image, symbols, model):
    """Check the linked pointer, length, reserved field and exact UTF-16 code units."""
    argv = _arguments(model)
    rva = symbols[GAME.ARGUMENT_ROWS]
    units = argv['rows'][0]['units']
    data = argv['rows'][0]['text'].encode('utf-16-le')
    require(rva > 0 and rva % 8 == 0, 'Unaligned server argument row')
    section = image.virtual_section(rva, 16 + len(data))
    require(not section['flags'] & 0xA0000000, 'Read-only argument data required')
    require(struct.unpack('<QII', image.at(rva, 16)) == (image.base + rva + 16, units, 0),
            'Server argument pointer or length differs')
    require(image.at(rva + 16, len(data)) == data, 'Linked server argument differs')
    return dict(rows_rva=rva, text_rva=rva + 16, argc=1, utf16_units=units, argument='nogui')
