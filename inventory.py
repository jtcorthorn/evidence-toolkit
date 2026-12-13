"""Deterministic manual scanner; no network, parsing, or source mutation."""
import argparse
import collections
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re

def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H%M%S.%fZ')

def fingerprint(path):
    before = path.stat()
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise RuntimeError('Source changed during hashing')
    return h.hexdigest(), after

def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.tmp')
    with temp.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, indent=2, ensure_ascii=False)
    os.replace(temp, path)

@contextlib.contextmanager
def lock(directory):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / 'writer.lock'
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump({'pid': os.getpid(), 'started_at': timestamp()}, stream)
    try:
        yield
    finally:
        path.unlink()

def processed_sources(root, config):
    """Completion lives in dated manifests plus processed notes, not this scanner."""
    found = {}
    pattern = config.get('manifest_glob')
    if not pattern:
        return found
    if '..' in Path(pattern).parts or Path(pattern).is_absolute():
        raise ValueError('Manifest glob must stay within root')
    for path in sorted(root.glob(pattern)):
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError('Out-of-scope manifest')
        for source in json.loads(path.read_text(encoding='utf-8')).get('documents', []):
            note = path.parent / 'notes' / (source['id'] + '.md')
            if note.exists() and not note.is_symlink() and note.resolve().is_relative_to(root):
                if re.search(r'^status: processed_with_limits\s*$', note.read_text(encoding='utf-8'), re.M):
                    found[source['sha256']] = note.relative_to(root).as_posix()
    return found

def collect(root, config, previous, processed, full_hash, state_dir):
    rows, errors = {}, []
    omitted = collections.Counter()
    extensions = {x.lower() for x in config['extensions']}
    names = {x.casefold() for x in config.get('exclude_directory_names', [])}
    paths = {x.casefold().strip('/') for x in config.get('exclude_paths', [])}
    def on_error(error):
        errors.append({'path': str(error.filename), 'error': str(error)})
    for current, directories, files in os.walk(root, followlinks=False, onerror=on_error):
        current = Path(current)
        kept = []
        for name in sorted(directories):
            path = current / name
            rel = path.relative_to(root).as_posix()
            if (path == state_dir or name.casefold() in names or rel.casefold() in paths
                or name.startswith('.') or path.is_symlink() or not path.resolve().is_relative_to(root)
                or getattr(path, 'is_junction', lambda: False)()):
                omitted['directories'] += 1
            else:
                kept.append(name)
        directories[:] = kept
        for name in sorted(files):
            path = current / name
            rel = path.relative_to(root).as_posix()
            if path.suffix.lower() not in extensions:
                omitted['other_files'] += 1
                continue
            if name.startswith('~$'):
                errors.append({'path': rel, 'error': 'Office lock file present'})
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                omitted['external_links'] += 1
                continue
            try:
                stat = path.stat()
                old = previous.get(rel, {})
                reuse = (not full_hash and old.get('size') == stat.st_size
                         and old.get('mtime_ns') == stat.st_mtime_ns and old.get('sha256'))
                sha = old['sha256'] if reuse else fingerprint(path)[0]
                after = path.stat()
                if (stat.st_size, stat.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise RuntimeError('Source changed during scan')
                owner = config.get('default_owner', 'human-led')
                for rule in config.get('owner_rules', []):
                    if rel.startswith(rule['prefix']):
                        owner = rule['owner']
                        break
                rows[rel] = {'path': rel, 'sha256': sha, 'size': stat.st_size,
                             'mtime_ns': stat.st_mtime_ns, 'owner': owner,
                             'processed_note': processed.get(sha), 'hash_reused': bool(reuse)}
            except (OSError, RuntimeError) as error:
                errors.append({'path': rel, 'error': str(error)})
    return rows, errors, dict(omitted)

def delta(previous, current, first, complete):
    events = []
    by_hash = collections.defaultdict(list)
    for path, row in previous.items():
        by_hash[row['sha256']].append(path)
    for path, row in current.items():
        if first:
            kind = 'baseline'
        elif path in previous:
            if previous[path]['sha256'] == row['sha256']:
                continue
            kind = 'modified'
        elif row['sha256'] in by_hash:
            kind = 'moved_or_renamed' if all(p not in current for p in by_hash[row['sha256']]) else 'duplicate_location'
        else:
            kind = 'new'
        events.append({'kind': kind, 'path': path, 'sha256': row['sha256'],
                       'previous_sha256': previous.get(path, {}).get('sha256'),
                       'previous_paths': by_hash.get(row['sha256'], [])})
    if complete:
        moved = {p for e in events if e['kind'] == 'moved_or_renamed' for p in e['previous_paths']}
        current_hashes = {r['sha256'] for r in current.values()}
        for path, row in previous.items():
            if path not in current and path not in moved:
                events.append({'kind': 'missing_location' if row['sha256'] in current_hashes else 'missing',
                               'path': path, 'sha256': row['sha256']})
    return events

def queue(rows, baseline, processed, history):
    grouped = collections.defaultdict(list)
    for path, row in rows.items():
        grouped[row['sha256']].append(path)
    return [{'sha256': sha, 'path': sorted(paths)[0], 'locations': sorted(paths),
             'owners': sorted({rows[p]['owner'] for p in paths}),
             'status': 'historical_unreviewed' if sha in baseline else 'new_or_modified',
             'supersedes_hashes': sorted({e['previous_sha256'] for e in history
                                         if e.get('sha256') == sha and e.get('previous_sha256')})}
            for sha, paths in sorted(grouped.items()) if sha not in processed]

def run(config_path, full_hash=False):
    config_path = Path(config_path).resolve()
    config = json.loads(config_path.read_text(encoding='utf-8'))
    root = (config_path.parent / config['root']).resolve()
    if not root.is_dir():
        raise ValueError('Configured source root is inaccessible')
    state_dir = (root / config.get('state_dir', '.evidence')).resolve()
    if state_dir == root or not state_dir.is_relative_to(root):
        raise ValueError('State directory must be a child of the authorized root')
    signature = hashlib.sha256(config_path.read_bytes()).hexdigest()
    with lock(state_dir):
        state_path = state_dir / 'state.json'
        old = json.loads(state_path.read_text(encoding='utf-8')) if state_path.exists() else {}
        if old and old['config_sha256'] != signature:
            raise ValueError('Scope changed: archive state and explicitly establish a new baseline')
        processed = processed_sources(root, config)
        files, errors, excluded = collect(root, config, old.get('files', {}), processed, full_hash or not old, state_dir)
        events = delta(old.get('files', {}), files, not old, not errors)
        effective = dict(old.get('files', {})) if errors else {}
        effective.update(files)
        # Partial first scans cannot establish complete baseline coverage.
        baseline = set(old.get('baseline_hashes', []))
        if not old or not old.get('baseline_complete', False):
            baseline.update(r['sha256'] for r in files.values())
            events = [e for e in events if e['kind'] != 'missing']
        history = old.get('change_history', []) + [e for e in events if e['kind'] != 'baseline']
        pending = queue(effective, baseline, processed, history)
        stamp = timestamp()
        summary = {'scan_id': stamp, 'status': 'partial' if errors else 'complete',
                   'locations': len(files), 'unique_contents': len({r['sha256'] for r in files.values()}),
                   'processed_contents': len({r['sha256'] for r in files.values() if r['sha256'] in processed}),
                   'hashed': sum(not r['hash_reused'] for r in files.values()),
                   'hashes_reused': sum(r['hash_reused'] for r in files.values()),
                   'change_counts': dict(collections.Counter(e['kind'] for e in events)),
                   'queue_counts': dict(collections.Counter(q['status'] for q in pending)),
                   'errors': errors, 'excluded': excluded}
        atomic_json(state_dir / 'scans' / (stamp + '.json'), {'summary': summary, 'files': files, 'changes': events})
        if state_path.exists():
            archive = state_dir / '_archive'
            archive.mkdir(exist_ok=True)
            (archive / ('state_' + stamp + '.json')).write_bytes(state_path.read_bytes())
        atomic_json(state_path, {'config_sha256': signature, 'baseline_complete': old.get('baseline_complete', False) or not errors,
                                'baseline_hashes': sorted(baseline), 'files': effective, 'change_history': history})
        atomic_json(state_dir / 'queue.json', pending)
        atomic_json(state_dir / 'LATEST.json', summary)
        return summary

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--full-hash', action='store_true')
    args = parser.parse_args()
    summary = run(args.config, args.full_hash)
    print(json.dumps(summary, indent=2))
    raise SystemExit(0 if summary['status'] == 'complete' else 2)

if __name__ == '__main__':
    main()
