"""Configuration drift between two stored backups."""
import difflib


def compute_drift(old_text, new_text):
    """Compare two configurations line by line; old_text is the older backup."""
    added = 0
    removed = 0
    lines = []

    diff = difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        lineterm='',
    )

    in_hunk = False
    for line in diff:
        if line.startswith('@@'):
            in_hunk = True
            lines.append({'kind': 'hunk', 'text': line})
        elif not in_hunk:
            continue  # ---/+++ file-header lines
        elif line.startswith('+'):
            added += 1
            lines.append({'kind': 'add', 'text': line[1:]})
        elif line.startswith('-'):
            removed += 1
            lines.append({'kind': 'remove', 'text': line[1:]})
        else:
            text = line[1:] if line.startswith(' ') else line
            lines.append({'kind': 'context', 'text': text})

    return {
        'identical': added == 0 and removed == 0,
        'added': added,
        'removed': removed,
        'lines': lines,
    }


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

SAMPLE_OLD = """\
hostname edge-router
!
no ip http server
!
ntp server 192.0.2.10
!
line vty 0 4
 transport input ssh
 login local
!
end
"""

SAMPLE_NEW = """\
hostname edge-router
!
no ip http server
!
ntp server 192.0.2.10
ntp server 192.0.2.11
logging host 192.0.2.50
!
line vty 0 4
 transport input ssh
 exec-timeout 5 0
!
end
"""

_MARK = {'add': '+', 'remove': '-', 'hunk': '@', 'context': ' '}


def _print_drift(name, old_text, new_text):
    result = compute_drift(old_text, new_text)
    print(f'=== {name} ===')
    if result['identical']:
        print('  No drift — the two configurations are identical.')
    else:
        print(f"  Drift: {result['added']} added, {result['removed']} removed")
    for line in result['lines']:
        print(f"  {_MARK[line['kind']]} {line['text']}")
    print(f"  -> identical={result['identical']} "
          f"added={result['added']} removed={result['removed']}")
    print()


if __name__ == '__main__':
    _print_drift('Drift between two configs', SAMPLE_OLD, SAMPLE_NEW)
    _print_drift('Identical configs', SAMPLE_NEW, SAMPLE_NEW)
