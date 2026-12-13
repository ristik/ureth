"""Extract failed cases from Hive's per-suite detail logs by byte offset."""

import json
from pathlib import Path
import sys

from validate_attempt import suite_reports


def collect(attempt):
    for path in suite_reports(attempt):
        try:
            report = json.loads(path.read_text())
        except (OSError, ValueError):
            continue  # An incomplete attempt may have left a partial report.
        details = report.get('testDetailsLog')
        if not details:
            continue
        source = attempt / 'details' / Path(details).name
        if not source.is_file():
            continue

        with source.open('rb') as log:
            size = source.stat().st_size
            for case_id, case in report['testCases'].items():
                result = case['summaryResult']
                if result['pass'] or not case_id.isascii() or not case_id.isdecimal():
                    continue
                offsets = result.get('log') or {}
                begin, end = offsets.get('begin'), offsets.get('end')
                if not isinstance(begin, int) or not isinstance(end, int) or not 0 <= begin < end <= size:
                    continue
                output = attempt / 'failed-cases'
                output.mkdir(exist_ok=True)
                log.seek(begin)
                (output / f'{path.stem}-case-{case_id}.log').write_bytes(log.read(end - begin))


if __name__ == '__main__':
    for attempt in Path(sys.argv[1]).glob('attempt-*'):
        collect(attempt)
