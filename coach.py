"""coach.py: Password Coach on the command line.

    python coach.py                                   asks for a password (hidden as you type) and rates it
    python coach.py --user asha.k                     the same, and checks the user name is not inside it
    python coach.py --file data/practice-passwords.csv
                                                      rates every practice password in the file
    python coach.py --file data/practice-passwords.csv --report results.csv
                                                      and saves the results, without the passwords, as CSV

It never prints, saves or sends a password. This file is done: your work is in strength.py.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import sys
from pathlib import Path

from strength import RATES, Report, analyse, time_to_guess

KINDS = {'word': 'common word', 'sequence': 'sequence', 'repeat': 'repeated character', 'keyboard': 'key row',
         'year': 'year', 'breached': 'breach list', 'brute force': 'random-looking'}


def describe(report: Report) -> str:
    """The parts in order, by kind and length: common word (8) + year (4) + random-looking (1)."""
    return ' + '.join(f'{KINDS[p.kind]} ({p.end - p.start})' for p in report.parts) or 'nothing'


def show(report: Report):
    print(f'Strength:  {report.strength} ({report.bits:.0f} bits; a simple meter would say '
          f'{report.charset_bits:.0f})')
    print(f'To guess:  {time_to_guess(report.bits, RATES["offline"])} offline, '
          f'{time_to_guess(report.bits, RATES["online"])} online with a lockout')
    print(f'Made of:   {describe(report)}')
    if report.problems:
        print(f'Policy:    {len(report.problems)} problem{"s" if len(report.problems) != 1 else ""}')
        for p in report.problems:
            print(f'  - {p}')
    else:
        print('Policy:    meets every rule')
    if report.advice:
        print('Advice:')
        for tip in report.advice:
            print(f'  - {tip}')


def rate_file(path: Path, report_path: Path | None = None):
    with open(path, newline='', encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    counts = {name: 0 for name in ('Weak', 'Moderate', 'Strong', 'Exceptional')}
    results = []
    print(f'{"Practice password":24} {"Strength":12} {"Bits":>4}  {"To guess offline":21} Policy')
    for row in rows:
        r = analyse(row['password'], row.get('username') or '')
        counts[r.strength] += 1
        policy = 'meets it' if not r.problems else f'{len(r.problems)} problem{"s" if len(r.problems) > 1 else ""}'
        offline, online = time_to_guess(r.bits, RATES['offline']), time_to_guess(r.bits, RATES['online'])
        print(f'{row["label"][:24]:24} {r.strength:12} {r.bits:4.0f}  {offline:21} {policy}')
        results.append({'label': row['label'], 'strength': r.strength, 'bits': round(r.bits, 1),
                        'simple_meter_bits': round(r.charset_bits, 1), 'offline': offline, 'online': online,
                        'policy_problems': len(r.problems), 'made_of': describe(r)})
    summary = ', '.join(f'{n} {name}' for name, n in counts.items())
    print(f'\n{len(rows)} passwords: {summary}')
    print('Offline: 100 billion guesses a second, about one graphics card against a fast hash.')
    if report_path:
        with open(report_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=list(results[0]))
            writer.writeheader()
            writer.writerows(results)
        print(f'Saved {len(results)} results to {report_path} (no passwords in it).')


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(description='Rate a password the way an attacker would try to guess it.')
    parser.add_argument('--user', default='', help='your user name: it must not be inside the password')
    parser.add_argument('--file', type=Path, help='a CSV of practice passwords (columns: label, password, ...)')
    parser.add_argument('--report', type=Path, help='with --file: save the results (no passwords) as CSV')
    args = parser.parse_args(argv)
    if args.file:
        rate_file(args.file, args.report)
        return
    try:
        password = getpass.getpass('Password (nothing shows as you type): ')
    except (EOFError, KeyboardInterrupt):
        print()
        return
    if not password:
        print('Nothing typed.')
        return
    show(analyse(password, args.user))


if __name__ == '__main__':
    main(sys.argv[1:])
