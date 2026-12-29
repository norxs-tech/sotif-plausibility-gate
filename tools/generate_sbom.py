#!/usr/bin/env python3
"""Write or check the SPDX 2.3 bill of materials of the repository.

    python3 tools/generate_sbom.py            write sbom/sotif-plausibility-gate.spdx.json
    python3 tools/generate_sbom.py --check    exit 1 when the file does not match the source tree

The version comes from CMakeLists.txt, the checksums from the files, the companion
packages from vendor/VENDORED.json.

SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
Copyright (c) 2026 norxs Technology LLC. All rights reserved.
"""
import datetime
import glob
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SBOM = os.path.join(ROOT, 'sbom', 'sotif-plausibility-gate.spdx.json')
LICENSE_ID = 'LicenseRef-norxs-RI-1.0'
COPYRIGHT = 'Copyright (c) 2026 norxs Technology LLC. All rights reserved.'
URL = 'https://github.com/norxs-tech/sotif-plausibility-gate'
MODULES = ('sotif-gate', 'pqc-kem-extension', 'pqc-signature-extension', 'v2x-trust-extension')


def read(name):
    with open(os.path.join(ROOT, name), 'rb') as f:
        return f.read()


def document(created):
    version = re.search(rb'project\([^)]*?VERSION\s+([0-9.]+)', read('CMakeLists.txt'), re.S).group(1).decode()
    names = ['CMakeLists.txt'] + sorted(
        os.path.relpath(p, ROOT).replace(os.sep, '/') for m in MODULES for part in ('include', 'src')
        for p in glob.glob(os.path.join(ROOT, m, part, '**', '*.[ch]pp'), recursive=True))
    files = [{'fileName': './' + n, 'SPDXID': f'SPDXRef-File-{i:03d}',
              'checksums': [{'algorithm': 'SHA1', 'checksumValue': hashlib.sha1(read(n), usedforsecurity=False).hexdigest()},
                            {'algorithm': 'SHA256', 'checksumValue': hashlib.sha256(read(n)).hexdigest()}],
              'licenseConcluded': LICENSE_ID, 'copyrightText': COPYRIGHT} for i, n in enumerate(names)]
    # SPDX 2.3, 7.9: the SHA-1 over the sorted SHA-1 values of the files.
    sums = ''.join(sorted(f['checksums'][0]['checksumValue'] for f in files))
    package = 'SPDXRef-Package-sotif-plausibility-gate'
    companions = [{
        'name': name, 'SPDXID': f'SPDXRef-Package-{name}', 'versionInfo': entry['version'],
        'supplier': 'Organization: norxs Technology LLC',
        'downloadLocation': f"git+{entry['repository']}.git@{entry['commit']}", 'filesAnalyzed': False,
        'licenseConcluded': LICENSE_ID, 'licenseDeclared': LICENSE_ID, 'copyrightText': COPYRIGHT,
        'primaryPackagePurpose': 'LIBRARY',
        'comment': f'Unmodified copy of {len(entry["files"])} files in vendor/{name}. The repository has its own SBOM.'}
        for name, entry in json.loads(read('vendor/VENDORED.json')).items()]
    return {
        'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
        'name': f'sotif-plausibility-gate-{version}',
        'documentNamespace': f'https://norxs.com/spdx/sotif-plausibility-gate-{version}',
        'creationInfo': {'created': created, 'creators': ['Organization: norxs Technology LLC', 'Tool: tools/generate_sbom.py'], 'licenseListVersion': '3.23'},
        'hasExtractedLicensingInfos': [{
            'licenseId': LICENSE_ID, 'name': 'norxs Reference Implementation License v1.0',
            'extractedText': 'See LICENSE file in repository root. Proprietary source-available license; commercial use requires a separate agreement with norxs Technology LLC.',
            'seeAlsos': [URL + '/blob/main/LICENSE']}],
        'packages': [
            {'name': 'sotif-plausibility-gate', 'SPDXID': package, 'versionInfo': version, 'supplier': 'Organization: norxs Technology LLC',
             'downloadLocation': URL, 'filesAnalyzed': True,
             'packageVerificationCode': {'packageVerificationCodeValue': hashlib.sha1(sums.encode(), usedforsecurity=False).hexdigest()},
             'licenseConcluded': LICENSE_ID, 'licenseDeclared': LICENSE_ID, 'licenseInfoFromFiles': [LICENSE_ID], 'copyrightText': COPYRIGHT,
             'primaryPackagePurpose': 'LIBRARY',
             'description': 'Plausibility gate for perception output, interfaces for ML-KEM and ML-DSA, and a V2X certificate chain check, C++14. No third-party dependencies.',
             'hasFiles': [f['SPDXID'] for f in files]}] + companions,
        'files': files,
        'relationships': [{'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES', 'relatedSpdxElement': package}]
        + [{'spdxElementId': package, 'relationshipType': 'DEPENDS_ON', 'relatedSpdxElement': c['SPDXID']} for c in companions]
        + [{'spdxElementId': package, 'relationshipType': 'CONTAINS', 'relatedSpdxElement': f['SPDXID']} for f in files],
    }


def main():
    try:
        with open(SBOM, encoding='utf-8') as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    created = old.get('creationInfo', {}).get('created', '')
    if document(created) == old:
        print(f"SBOM matches the source tree: {old['name']}, {len(old['files'])} files")
        return 0
    if '--check' in sys.argv[1:]:
        print('SBOM does not match the source tree. Run: python3 tools/generate_sbom.py')
        return 1
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    with open(SBOM, 'w', encoding='utf-8') as f:
        json.dump(document(now), f, indent=2, ensure_ascii=False)
        f.write('\n')
    print('SBOM written')
    return 0


if __name__ == '__main__':
    sys.exit(main())
