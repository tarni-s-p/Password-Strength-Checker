"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,
    'need_lower': True,
    'need_upper': True,
    'need_digit': True,
    'need_symbol': True,
    'passphrase_length': 20,
}

RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    start: int
    end: int
    kind: str
    guesses: float
    detail: str = ''


@dataclass
class Report:
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# Practice files
def _lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding='utf-8').splitlines()
        if line.strip() and not line.startswith('#')
    ]


def load_ranked(path: Path) -> dict[str, int]:
    ranked: dict[str, int] = {}

    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)

    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100


# TODO 1: Policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    problems = []

    if len(password) < policy['min_length']:
        problems.append(
            f"Use at least {policy['min_length']} characters."
        )

    if len(password) < policy['passphrase_length']:
        kinds = {char_kind(ch)[0] for ch in password}

        if policy['need_lower'] and 'lower' not in kinds:
            problems.append("Add at least one lowercase letter (a-z).")

        if policy['need_upper'] and 'upper' not in kinds:
            problems.append("Add at least one uppercase letter (A-Z).")

        if policy['need_digit'] and 'digit' not in kinds:
            problems.append("Add at least one number (0-9).")

        if policy['need_symbol'] and not (
            'symbol' in kinds or 'other' in kinds
        ):
            problems.append("Add at least one symbol or special character.")

    if username and username.casefold() in password.casefold():
        problems.append("Do not include your username in your password.")

    return problems


# TODO 2: Character-set bits
def charset_bits(password: str) -> float:
    if not password:
        return 0.0

    pool = sum(size for _, size in {char_kind(ch) for ch in password})
    return len(password) * math.log2(pool)


# Patterns
LEET = {
    '4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g',
    '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
    '7': 't', '+': 't', '2': 'z'
}

KEY_ROWS = [
    '`1234567890-=',
    'qwertyuiop[]\\',
    "asdfghjkl;'",
    'zxcvbnm,./'
]


def _plain_forms(piece: str) -> list[str]:
    forms = ['']

    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]

    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)

    if upper == 0:
        return 1

    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2

    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    found = []

    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]

            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(
                        ch.lower() not in 'abcdefghijklmnopqrstuvwxyz'
                        for ch in piece
                    )

                    guesses = (
                        words[form]
                        * _case_variants(piece)
                        * 2 ** min(swapped, 4)
                    )

                    found.append(
                        Match(
                            i, j, 'word', guesses,
                            'swapped' if swapped else ''
                        )
                    )
                    break

    return found


def find_keyboard(password: str) -> list[Match]:
    found = []
    low = password.lower()

    for i in range(len(low)):
        best = 0

        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i

                while j < len(low) and low[i:j + 1] in line:
                    j += 1

                best = max(best, j - i)

        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))

    return found


def find_repeats(password: str) -> list[Match]:
    found = []
    i = 0

    while i < len(password):
        j = i

        while j < len(password) and password[j] == password[i]:
            j += 1

        if j - i >= 3:
            found.append(
                Match(
                    i, j, 'repeat',
                    char_kind(password[i])[1] * (j - i)
                )
            )

        i = j

    return found


def find_years(password: str) -> list[Match]:
    return [
        Match(i, i + 4, 'year', 140)
        for i in range(len(password) - 3)
        if password[i:i + 4].isdigit()
        and 1900 <= int(password[i:i + 4]) <= 2039
    ]


# TODO 3: Sequences
def find_sequences(password: str) -> list[Match]:
    found = []
    i = 0

    while i < len(password) - 2:
        first_kind = char_kind(password[i])[0]
        difference = ord(password[i + 1]) - ord(password[i])

        if difference not in (1, -1):
            i += 1
            continue

        if char_kind(password[i + 1])[0] != first_kind:
            i += 1
            continue

        j = i + 2

        while j < len(password):
            if char_kind(password[j])[0] != first_kind:
                break

            if ord(password[j]) - ord(password[j - 1]) != difference:
                break

            j += 1

        length = j - i

        if length >= 3:
            start_char = password[i]

            if first_kind == 'digit':
                starts = 4 if start_char in '019' else 10
            elif first_kind in ('lower', 'upper'):
                starts = 4 if start_char in 'azAZ' else 26
            else:
                starts = 4

            guesses = starts * length

            if difference == -1:
                guesses *= 2

            found.append(Match(i, j, 'sequence', guesses))
            i = j - 1
        else:
            i += 1

    return found


def all_matches(password: str) -> list[Match]:
    found = (
        find_words(password)
        + find_keyboard(password)
        + find_repeats(password)
        + find_years(password)
    )

    found += find_sequences(password)

    if password in BREACHED:
        found.append(
            Match(0, len(password), 'breached', BREACHED[password])
        )

    return found


# TODO 4: Cheapest cover
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    length = len(password)

    if length == 0:
        return 0.0, []

    by_start = {}

    for match in matches:
        if (
            0 <= match.start < match.end <= length
            and match.guesses > 0
        ):
            by_start.setdefault(match.start, []).append(match)

    dp = [float('inf')] * (length + 1)
    previous = [None] * (length + 1)
    dp[0] = 0.0

    for i in range(length):
        if dp[i] == float('inf'):
            continue

        brute_guesses = char_kind(password[i])[1]
        brute_cost = math.log2(brute_guesses)

        if dp[i] + brute_cost < dp[i + 1]:
            dp[i + 1] = dp[i] + brute_cost
            previous[i + 1] = (
                i,
                Match(i, i + 1, 'brute force', brute_guesses)
            )

        for match in by_start.get(i, []):
            cost = math.log2(match.guesses)
            end = match.end

            if dp[i] + cost < dp[end]:
                dp[end] = dp[i] + cost
                previous[end] = (i, match)

    selected = []
    position = length

    while position > 0:
        item = previous[position]

        if item is None:
            break

        start, match = item
        selected.append(match)
        position = start

    selected.reverse()

    parts = []

    for match in selected:
        if (
            parts
            and match.kind == 'brute force'
            and parts[-1].kind == 'brute force'
            and parts[-1].end == match.start
        ):
            old = parts[-1]

            parts[-1] = Match(
                old.start,
                match.end,
                'brute force',
                old.guesses * match.guesses
            )
        else:
            parts.append(match)

    return dp[length], parts


# TODO 5: Classification
def classify(bits: float, breached: bool = False) -> str:
    if breached:
        return 'Weak'

    for minimum, name in CLASSES:
        if bits >= minimum:
            return name

    return 'Weak'


# TODO 6: Advice
def advice(report: Report) -> list[str]:
    suggestions = []

    # 1. Breached password warning
    if report.breached:
        suggestions.append(
            "This password appears in the breach list. Choose a completely new password."
        )

    # 2. Length warning: includes exact phrase 'add 1' when one is missing
    if report.length < POLICY['min_length']:
        missing = POLICY['min_length'] - report.length

        suggestions.append(
            f"Your password is too short: add {missing} more character"
            f"{'s' if missing != 1 else ''} to reach {POLICY['min_length']}."
        )

    # 3. Pattern warnings
    if report.strength in ('Weak', 'Moderate'):
        kinds = {part.kind for part in report.parts}

        if 'word' in kinds:
            word_parts = [
                part for part in report.parts
                if part.kind == 'word'
            ]

            if any(
                part.end - part.start >= report.length / 2
                for part in word_parts
            ):
                suggestions.append(
                    "Avoid common dictionary words. Use a less predictable passphrase."
                )

            if any(part.detail == 'swapped' for part in word_parts):
                suggestions.append(
                    "Avoid replacing letters with predictable look-alike symbols."
                )

        if 'sequence' in kinds:
            suggestions.append(
                "Avoid predictable sequences such as abc or 123."
            )

        if 'keyboard' in kinds:
            suggestions.append(
                "Avoid neighbouring keyboard keys or keyboard patterns."
            )

        if 'repeat' in kinds:
            suggestions.append(
                "Avoid repeating the same character several times."
            )

        if 'year' in kinds:
            suggestions.append(
                "Avoid using predictable years or dates."
            )

    # Keep at most four suggestions
    suggestions = suggestions[:4]

    # 4. Feedback if there are no problems
    if not suggestions:
        if report.strength in ('Strong', 'Exceptional'):
            suggestions.append(
                "Good work! Keep using a unique password for this account."
            )
        else:
            suggestions.append(
                "Try a longer and less predictable password."
            )

    return suggestions


# Putting it together
def time_to_guess(bits: float, rate: float) -> str:
    seconds = 2 ** min(bits, 200) / rate

    for size, unit in [
        (31_557_600 * 1e6, None),
        (31_557_600, 'year'),
        (86_400, 'day'),
        (3_600, 'hour'),
        (60, 'minute'),
        (1, 'second')
    ]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'

            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'

    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)

    report = Report(
        len(password),
        naive,
        bits,
        classify(bits, breached),
        breached,
        check_policy(password, username),
        parts
    )

    report.advice = advice(report)
    return report