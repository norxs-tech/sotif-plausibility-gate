#!/usr/bin/env python3
"""Keep the files under vendor/ identical to their repositories.

    python3 tools/check_vendor.py                      compare with vendor/VENDORED.json
    python3 tools/check_vendor.py --upstream           also compare with the commit on GitHub
    python3 tools/check_vendor.py --update NAME PATH   copy the files from a local clone, whose
                                                       commit and version become the reference

SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
Copyright (c) 2026 norxs Technology LLC. All rights reserved.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(ROOT, 'vendor')
LIST = os.path.join(VENDOR, 'VENDORED.json')


def sha256(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def present(name):
    top = os.path.join(VENDOR, name)
    return sorted(os.path.relpath(os.path.join(d, f), top).replace(os.sep, '/')
                  for d, _, files in os.walk(top) for f in files)


def git(cwd, *args):
    return subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def compare(entries, base_of):
    problems = []
    for name, entry in entries.items():
        if present(name) != sorted(entry['files']):
            problems.append(f'{name}: the list of files differs from vendor/')
        base = base_of(name, entry)
        for file, expected in entry['files'].items():
            path = os.path.join(base, file)
            if not os.path.isfile(path) or sha256(path) != expected:
                problems.append(f'{name}: {file} differs')
    return problems


def update(entries, name, clone):
    if git(clone, 'status', '--porcelain'):
        sys.exit('The clone has changes that are not committed.')
    with open(os.path.join(clone, 'CMakeLists.txt'), encoding='utf-8') as f:
        version = re.search(r'project\([^)]*?VERSION\s+([0-9.]+)', f.read(), re.S).group(1)
    files = {}
    for file in present(name):
        with open(os.path.join(clone, file), 'rb') as f:
            data = f.read()
        with open(os.path.join(VENDOR, name, file), 'wb') as f:
            f.write(data)
        files[file] = hashlib.sha256(data).hexdigest()
    entries[name] = {'repository': f'https://github.com/norxs-tech/{name}', 'version': version,
                     'commit': git(clone, 'rev-parse', 'HEAD'), 'files': files}
    with open(LIST, 'w', encoding='utf-8') as f:
        json.dump(dict(sorted(entries.items())), f, indent=2)
        f.write('\n')
    print(f'{name} {version}: {len(files)} files')


def main():
    entries = {}
    if os.path.exists(LIST):
        with open(LIST, encoding='utf-8') as f:
            entries = json.load(f)

    if sys.argv[1:2] == ['--update'] and len(sys.argv) == 4:
        update(entries, sys.argv[2], sys.argv[3])
        return 0

    problems = compare(entries, lambda name, _: os.path.join(VENDOR, name))
    if '--upstream' in sys.argv[1:]:
        with tempfile.TemporaryDirectory() as tmp:
            def fetch(name, entry):
                clone = os.path.join(tmp, name)
                os.mkdir(clone)
                git(clone, 'init', '-q')
                git(clone, 'fetch', '-q', '--depth', '1', entry['repository'], entry['commit'])
                git(clone, 'checkout', '-q', 'FETCH_HEAD')
                return clone
            problems += compare(entries, fetch)

    for problem in problems:
        print(problem)
    if not problems:
        print(', '.join(f"{n} {e['version']} ({e['commit'][:7]})" for n, e in entries.items()) + ': identical')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
