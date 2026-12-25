"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
# The checks for Task 1: Password Coach. Each one calls your functions in strength.py with passwords
# whose answers are worked out by hand in the guide.
import csv
import math


def s():
    return load('strength')


def practice_rows():
    with open(HERE / 'data' / 'practice-passwords.csv', newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


@check('The practice files load: word list, breach list and practice passwords')
def _():
    m = s()
    expect(len(m.WORDS) >= 400 and m.WORDS.get('password') == 1, 'data/common-words.txt did not load as expected')
    expect(len(m.BREACHED) >= 9000, 'data/breached-sample.txt did not load as expected')
    rows = practice_rows()
    expect(len(rows) >= 15 and {'label', 'password', 'username'} <= set(rows[0]),
           'data/practice-passwords.csv should have label, password and username columns')


@check('find_words() spots common words in any case, even with look-alike symbols (done for you)')
def _():
    m = s()
    for pw, piece in [('sunshine', 'sunshine'), ('MONKEY99', 'MONKEY'), ('P@ssw0rd', 'P@ssw0rd')]:
        found = [x for x in m.find_words(pw) if pw[x.start:x.end] == piece]
        expect(found, f'find_words({pw!r}) did not find {piece!r}')


@check('check_policy(): a short password is told the minimum length')
def _():
    problems = s().check_policy('Ab1!efg')
    expect(isinstance(problems, list), f'check_policy() should return a list of problems, got {short(problems)}')
    expect(any('12' in p for p in problems), f"check_policy('Ab1!efg') should mention 12 characters, got {short(problems)}")


@check('check_policy(): each missing kind of character is a problem of its own')
def _():
    m = s()
    for pw, want, why in [('abcdefghijklmn', 3, 'no capital, digit or symbol'),
                          ('ABCDEFGHIJKL1!', 1, 'no lowercase letter'),
                          ('abcdefghIJKL1 ', 0, 'a space counts as a symbol')]:
        got = m.check_policy(pw)
        expect(len(got) == want, f'{pw!r} ({why}): expected {want} problem(s), got {short(got)}')


@check('check_policy(): long passphrases skip the four kinds; the user name is not allowed inside')
def _():
    m = s()
    got = m.check_policy('lamp orbit velvet canoe')
    expect(got == [], f'a 23-character passphrase should meet the policy, got {short(got)}')
    got = m.check_policy('Student42!!xyz', username='student42')
    expect(len(got) == 1, f"'Student42!!xyz' with user name student42: expected 1 problem, got {short(got)}")
    got = m.check_policy('Kx9!mP2#qL7$', policy={**m.POLICY, 'min_length': 16})
    expect(any('16' in p for p in got), 'check_policy() should use the policy it is given, not only POLICY')


@check('charset_bits(): length x log2(pool), where pool adds up the kinds of characters used')
def _():
    m = s()
    for pw, pool in [('abcdefgh', 26), ('Abcdefgh', 52), ('Abcdef12', 62), ('Abcde12!', 95), ('12345678', 10),
                     ('héllo', 126)]:
        want, got = len(pw) * math.log2(pool), m.charset_bits(pw)
        expect(isinstance(got, (int, float)) and abs(got - want) < 0.01,
               f'charset_bits({pw!r}) should be {want:.2f} (pool {pool}), got {short(got)}')
    expect(m.charset_bits('') == 0, "charset_bits('') should be 0")


@check('find_sequences(): runs of three or more that go up or down, with their guesses')
def _():
    m = s()
    for pw, want in [('abcd', [(0, 4, 16)]), ('xx9876', [(2, 6, 32)]), ('mnop', [(0, 4, 104)]), ('ab', []),
                     ('abd', [])]:
        got = [(x.start, x.end, x.guesses) for x in m.find_sequences(pw)]
        expect(got == want, f'find_sequences({pw!r}): expected (start, end, guesses) {want}, got {short(got)}')
    expect(all(x.kind == 'sequence' for x in m.find_sequences('abcd')), "a sequence Match should have kind 'sequence'")


@check('find_sequences(): kinds do not mix, and the last character can start the next run')
def _():
    m = s()
    for pw, want, why in [('xyz123', [(0, 3), (3, 6)], 'letters, then digits'),
                          ('789:;', [(0, 3)], 'the : after 9 is not a digit'),
                          ('1234321', [(0, 4), (3, 7)], 'up, then down from the 4')]:
        got = [(x.start, x.end) for x in m.find_sequences(pw)]
        expect(got == want, f'find_sequences({pw!r}) ({why}): expected {want}, got {short(got)}')


@check('cheapest_cover(): with no patterns, every character is brute force')
def _():
    m = s()
    bits, parts = m.cheapest_cover('qzx', [])
    expect(abs(bits - 3 * math.log2(26)) < 0.01, f"'qzx' should cost {3 * math.log2(26):.2f} bits, got {short(bits)}")
    expect([(p.start, p.end, p.kind) for p in parts] == [(0, 3, 'brute force')],
           f'neighbouring brute-force characters should be joined into one part, got {short(parts, 120)}')
    want = math.log2(26) + math.log2(10) + math.log2(33)
    bits, _ = m.cheapest_cover('a1!', [])
    expect(abs(bits - want) < 0.01, f"'a1!' should cost log2(26) + log2(10) + log2(33) = {want:.2f}, got {short(bits)}")


@check('cheapest_cover(): finds the cheapest chain of overlapping parts')
def _():
    m = s()
    M = m.Match
    bits, parts = m.cheapest_cover('password1', [M(0, 8, 'word', 2), M(0, 4, 'word', 30), M(4, 8, 'word', 20)])
    want = math.log2(2) + math.log2(10)
    expect(abs(bits - want) < 0.01, f"'password1' should cost {want:.2f} bits (password, then 1), got {short(bits)}")
    expect([p.kind for p in parts] == ['word', 'brute force'], f'expected word + brute force, got {[p.kind for p in parts]}')
    bits, _ = m.cheapest_cover('catdog', [M(0, 3, 'word', 50), M(3, 6, 'word', 40), M(1, 4, 'word', 2)])
    want = math.log2(50) + math.log2(40)
    expect(abs(bits - want) < 0.01, f"'catdog' should cost {want:.2f} bits (cat + dog), got {short(bits)}: "
           'the cheapest single part is not always part of the cheapest chain')
    bits, _ = m.cheapest_cover('ab', [M(0, 2, 'word', 10_000)])
    expect(abs(bits - 2 * math.log2(26)) < 0.01, 'a match that costs more than its characters one by one should be left out')


@check('classify(): Weak, Moderate, Strong and Exceptional start at 0, 40, 60 and 80 bits')
def _():
    m = s()
    for bits, want in [(0, 'Weak'), (39.9, 'Weak'), (40, 'Moderate'), (59.9, 'Moderate'), (60, 'Strong'),
                       (79.99, 'Strong'), (80, 'Exceptional'), (200, 'Exceptional')]:
        got = m.classify(bits)
        expect(got == want, f'classify({bits}) should be {want!r}, got {short(got)}')
    expect(m.classify(120, breached=True) == 'Weak', 'a password on the breach list is Weak, whatever its bits')


@check('Patterns pull the bits far below what a simple meter says')
def _():
    m = s()
    for pw in ['P@ssw0rd2024', 'Cricket#2023', 'abcd1234']:
        bits, _ = m.cheapest_cover(pw, m.all_matches(pw))
        naive = m.charset_bits(pw)
        expect(bits < 25 < 40 < naive, f'{pw!r}: expected under 25 bits (a simple meter says {naive:.0f}), got {bits:.1f}')


@check('analyse(): four plain words beat a short password full of symbols')
def _():
    m = s()
    phrase, mixed = m.analyse('lamp orbit velvet canoe'), m.analyse('P@ssw0rd!')
    expect(phrase.bits > mixed.bits + 40, f'expected the passphrase far ahead: {phrase.bits:.0f} against {mixed.bits:.0f} bits')
    expect(phrase.strength in ('Strong', 'Exceptional') and mixed.strength == 'Weak',
           f'expected Strong or Exceptional against Weak, got {phrase.strength} and {mixed.strength}')
    expect(phrase.problems == [] and mixed.problems, 'the passphrase meets the policy; the 9-character one does not')


@check('advice(): the most important first, at most four, and never a piece of the password')
def _():
    m = s()
    first = m.analyse('iloveyou123').advice
    expect(first and 'breach' in first[0].lower(), f'a breached password should hear about it first, got {short(first, 90)}')
    tips = m.analyse('Mumbai@1998').advice
    expect(any('add 1 ' in t for t in tips), f"'Mumbai@1998' is 11 characters: the advice should say add 1, got {short(tips, 90)}")
    tips = m.analyse('t7#Qm9vLx2!pR4zW').advice
    expect(len(tips) == 1 and 'good' in tips[0].lower(), f'a Strong random password needs only praise, got {short(tips, 90)}')
    for pw in ['iloveyou123', 'Mumbai@1998', 'P@ssw0rd2024', 'aaaa1111', 'qwerty123', 'monkey2024']:
        tips = m.analyse(pw).advice
        expect(1 <= len(tips) <= 4, f'{pw!r}: expected 1 to 4 pieces of advice, got {len(tips)}')
        for tip in tips:
            for i in range(len(pw) - 3):
                expect(pw[i:i + 4].lower() not in tip.lower(), f'the advice for one password repeats part of it: {tip!r}')


@check('coach.py --file rates every practice password and saves a report with no passwords in it')
def _():
    import contextlib
    import io
    work = workdir()
    out_csv = work / 'results.csv'
    coach = load('coach')
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        coach.main(['--file', str(work / 'data' / 'practice-passwords.csv'), '--report', str(out_csv)])
    text, rows = buf.getvalue(), practice_rows()
    expect(f'{len(rows)} passwords:' in text, f'expected the summary line "{len(rows)} passwords: ..."')
    saved = out_csv.read_text(encoding='utf-8')
    expect(len(saved.strip().splitlines()) == len(rows) + 1, 'expected a header and one line per password in the report')
    leaked = [r['password'] for r in rows if r['password'] in saved or r['password'] in text]
    expect(not leaked, 'a password was printed or saved: the tool must never show one')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)
