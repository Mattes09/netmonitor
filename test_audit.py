"""Unit tests for the audit and drift engines. Run: python3 test_audit.py"""
import json

from audit import audit_config, COMPLIANCE_RULES, WEAK_SAMPLE, HARDENED_SAMPLE
from drift import compute_drift


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_RULE_IDS = {rule['id'] for rule in COMPLIANCE_RULES}


def _rule_id(rule_id):
    """Return *rule_id*, asserting it really exists in COMPLIANCE_RULES."""
    assert rule_id in _RULE_IDS, f'unknown rule id {rule_id!r}; have {sorted(_RULE_IDS)}'
    return rule_id


ID_SVC_PASSWORD_ENCRYPTION = _rule_id('svc_password_encryption')
ID_ENABLE_SECRET           = _rule_id('enable_secret')
ID_NO_ENABLE_PASSWORD      = _rule_id('no_enable_password')
ID_VTY_SSH                 = _rule_id('vty_ssh')
ID_NO_TELNET               = _rule_id('no_telnet')
ID_NO_TRANSPORT_ALL        = _rule_id('no_transport_all')
ID_HTTP_SERVER_DISABLED    = _rule_id('http_server_disabled')
ID_SNMP_NO_DEFAULT_COMM    = _rule_id('snmp_no_default_comm')
ID_LOGGING_CONFIGURED      = _rule_id('logging_configured')
ID_NTP_CONFIGURED          = _rule_id('ntp_configured')


def verdict(config_text, rule_id):
    """Return the single result dict for *rule_id* from auditing *config_text*."""
    results, _ = audit_config(config_text)
    for r in results:
        if r['id'] == rule_id:
            return r
    raise KeyError(rule_id)


def assert_pass(config_text, rule_id):
    r = verdict(config_text, rule_id)
    assert r['status'] == 'pass', (
        f'expected {rule_id} to pass, got {r["status"]} (detail: {r["detail"]!r})'
    )


def assert_fail(config_text, rule_id):
    r = verdict(config_text, rule_id)
    assert r['status'] == 'fail', (
        f'expected {rule_id} to fail, got {r["status"]} (detail: {r["detail"]!r})'
    )


# Contains none of the audited settings
BARE = "hostname bare-router\n!\nend\n"


# ---------------------------------------------------------------------------
# Per-rule cases
# ---------------------------------------------------------------------------

def test_service_password_encryption():
    assert_pass("service password-encryption", ID_SVC_PASSWORD_ENCRYPTION)
    assert_fail(BARE, ID_SVC_PASSWORD_ENCRYPTION)


def test_enable_secret():
    assert_pass("enable secret 9 $9$abcdefghij", ID_ENABLE_SECRET)
    assert_fail(BARE, ID_ENABLE_SECRET)


def test_no_enable_password():
    assert_fail("enable password 7 0822455D0A16", ID_NO_ENABLE_PASSWORD)
    assert_pass(BARE, ID_NO_ENABLE_PASSWORD)
    # `enable secret` must not be mistaken for `enable password`.
    assert_pass("enable secret 9 $9$abcdefghij", ID_NO_ENABLE_PASSWORD)


def test_vty_ssh_required():
    assert_pass("line vty 0 4\n transport input ssh", ID_VTY_SSH)
    assert_fail(BARE, ID_VTY_SSH)


def test_telnet_forbidden():
    assert_fail("line vty 0 4\n transport input telnet", ID_NO_TELNET)
    assert_pass(BARE, ID_NO_TELNET)
    assert_pass("line vty 0 4\n transport input ssh", ID_NO_TELNET)


def test_transport_input_all_forbidden():
    assert_fail("line vty 0 4\n transport input all", ID_NO_TRANSPORT_ALL)
    assert_pass(BARE, ID_NO_TRANSPORT_ALL)
    assert_pass("line vty 0 4\n transport input ssh", ID_NO_TRANSPORT_ALL)


def test_http_server_disabled():
    assert_fail("ip http server", ID_HTTP_SERVER_DISABLED)
    assert_pass(BARE, ID_HTTP_SERVER_DISABLED)


def test_http_server_negation_anchor():
    """`no ip http server` must pass."""
    assert_pass("no ip http server", ID_HTTP_SERVER_DISABLED)
    assert_pass("no ip http server\nno ip http secure-server\n", ID_HTTP_SERVER_DISABLED)


def test_snmp_default_communities():
    assert_fail("snmp-server community public RO", ID_SNMP_NO_DEFAULT_COMM)
    # Upper case must fail too.
    assert_fail("snmp-server community PUBLIC RO", ID_SNMP_NO_DEFAULT_COMM)
    assert_fail("snmp-server community private RW", ID_SNMP_NO_DEFAULT_COMM)
    assert_pass("snmp-server community Zx91-mgmt RO", ID_SNMP_NO_DEFAULT_COMM)
    assert_pass(BARE, ID_SNMP_NO_DEFAULT_COMM)


def test_remote_syslog():
    assert_pass("logging host 10.0.0.100", ID_LOGGING_CONFIGURED)
    # Older form without `host`
    assert_pass("logging 10.0.0.100", ID_LOGGING_CONFIGURED)
    # Local logging does not satisfy the rule.
    local_only = (
        "logging buffered 64000\n"
        "logging console critical\n"
        "logging trap informational\n"
    )
    assert_fail(local_only, ID_LOGGING_CONFIGURED)
    assert_fail(BARE, ID_LOGGING_CONFIGURED)


def test_ntp_configured():
    assert_pass("ntp server 216.239.35.0", ID_NTP_CONFIGURED)
    assert_fail(BARE, ID_NTP_CONFIGURED)


# ---------------------------------------------------------------------------
# Split-range VTY cases
# ---------------------------------------------------------------------------

SPLIT_VTY = (
    "line vty 0 4\n"
    " transport input ssh\n"
    "line vty 5 15\n"
    " transport input telnet\n"
)

SPLIT_VTY_ALL = (
    "line vty 0 4\n"
    " transport input ssh\n"
    "line vty 5 15\n"
    " transport input all\n"
)


def test_split_range_vty_telnet_detected():
    """SSH on VTY 0-4 and Telnet on 5-15: the SSH rule passes, the Telnet rule fails."""
    assert_pass(SPLIT_VTY, ID_VTY_SSH)
    assert_fail(SPLIT_VTY, ID_NO_TELNET)


def test_split_range_vty_transport_all_detected():
    assert_pass(SPLIT_VTY_ALL, ID_VTY_SSH)
    assert_fail(SPLIT_VTY_ALL, ID_NO_TRANSPORT_ALL)


# ---------------------------------------------------------------------------
# Missing, partial and restructured input (test_limit_*: known limits)
# ---------------------------------------------------------------------------

def _statuses(config_text):
    """Map rule id -> 'pass' / 'fail' for *config_text*."""
    results, _ = audit_config(config_text)
    return {r['id']: r['status'] for r in results}


_PRESENCE_RULES = {r['id'] for r in COMPLIANCE_RULES if r['check'] == 'must_contain'}
_ABSENCE_RULES = {r['id'] for r in COMPLIANCE_RULES if r['check'] == 'must_not_contain'}


def test_limit_empty_text_scores_50():
    """Empty text scores 50%: a prohibition passes when there is nothing to search."""
    for text in ('', '\n\n', BARE):
        statuses = _statuses(text)
        assert all(statuses[i] == 'fail' for i in _PRESENCE_RULES), text
        assert all(statuses[i] == 'pass' for i in _ABSENCE_RULES), text
        assert audit_config(text)[1]['score'] == 50


def test_missing_vty_block_fails_ssh_rule():
    without_vty = HARDENED_SAMPLE.replace(
        'line vty 0 4\n transport input ssh\n login local\n', '')
    assert without_vty != HARDENED_SAMPLE
    statuses = _statuses(without_vty)
    assert statuses[ID_VTY_SSH] == 'fail'
    assert [i for i, s in statuses.items() if s == 'fail'] == [ID_VTY_SSH]
    assert audit_config(without_vty)[1]['score'] == 90


def test_limit_truncated_capture_hides_violations():
    """A capture cut off before the VTY lines hides the violations in them."""
    truncated = WEAK_SAMPLE[:WEAK_SAMPLE.index('line vty')]
    assert_pass(truncated, ID_NO_TELNET)
    assert_pass(truncated, ID_NO_TRANSPORT_ALL)
    assert audit_config(truncated)[1]['score'] == 40


def test_line_order_does_not_change_verdicts():
    for sample in (WEAK_SAMPLE, HARDENED_SAMPLE):
        reordered = '\n'.join(reversed(sample.splitlines())) + '\n'
        assert reordered != sample
        assert _statuses(reordered) == _statuses(sample)


def test_line_endings_and_trailing_spaces_do_not_change_verdicts():
    for sample in (WEAK_SAMPLE, HARDENED_SAMPLE):
        crlf = sample.replace('\n', '\r\n')
        trailing = '\n'.join(line + '  ' for line in sample.splitlines()) + '\n'
        assert _statuses(crlf) == _statuses(sample)
        assert _statuses(trailing) == _statuses(sample)


def test_capture_header_does_not_change_verdicts():
    header = 'Building configuration...\n\nCurrent configuration : 7412 bytes\n!\n'
    for sample in (WEAK_SAMPLE, HARDENED_SAMPLE):
        assert _statuses(header + sample) == _statuses(sample)


def test_remote_syslog_vrf_and_ipv6_forms():
    assert_pass('logging host 10.0.0.100 vrf Mgmt-intf', ID_LOGGING_CONFIGURED)
    assert_pass('logging host ipv6 2001:db8::50', ID_LOGGING_CONFIGURED)


def test_limit_vty_range_without_transport_line_not_detected():
    """A VTY range without a `transport input` line is not detected."""
    config = HARDENED_SAMPLE.replace(
        ' login local\n', ' login local\nline vty 5 15\n login local\n')
    assert config != HARDENED_SAMPLE
    assert_pass(config, ID_VTY_SSH)
    assert audit_config(config)[1]['score'] == 100


def test_limit_non_canonical_text_fails_presence_rules():
    """Abbreviated or upper-case commands are not recognised."""
    assert_fail('serv password-enc', ID_SVC_PASSWORD_ENCRYPTION)
    assert_fail('line vty 0 4\n trans in ssh', ID_VTY_SSH)
    assert_fail(HARDENED_SAMPLE.upper(), ID_ENABLE_SECRET)


# ---------------------------------------------------------------------------
# Self-test regression guard
# ---------------------------------------------------------------------------

def test_weak_sample_scores_20():
    _, summary = audit_config(WEAK_SAMPLE)
    assert summary['score'] == 20, f"WEAK_SAMPLE score {summary['score']}, expected 20"


def test_hardened_sample_scores_100():
    _, summary = audit_config(HARDENED_SAMPLE)
    assert summary['score'] == 100, f"HARDENED_SAMPLE score {summary['score']}, expected 100"


def test_summary_counts_consistent():
    results, summary = audit_config(WEAK_SAMPLE)
    assert summary['total'] == len(COMPLIANCE_RULES) == len(results)
    assert summary['passed'] + summary['failed'] == summary['total']


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------

def _serialise(obj):
    return json.dumps(obj, sort_keys=True)


def test_audit_is_deterministic():
    runs = [_serialise(audit_config(WEAK_SAMPLE)) for _ in range(20)]
    assert len(set(runs)) == 1, 'audit_config(WEAK_SAMPLE) is not deterministic'


def test_drift_is_deterministic():
    runs = [_serialise(compute_drift(DRIFT_OLD, DRIFT_NEW)) for _ in range(20)]
    assert len(set(runs)) == 1, 'compute_drift is not deterministic'


# ---------------------------------------------------------------------------
# Drift basics
# ---------------------------------------------------------------------------

DRIFT_OLD = (
    "hostname edge-router\n"
    "ntp server 192.0.2.10\n"
    "logging host 192.0.2.50\n"
    "end\n"
)

DRIFT_NEW = (
    "hostname edge-router\n"
    "ntp server 198.51.100.10\n"
    "logging host 198.51.100.50\n"
    "end\n"
)


def test_drift_identical():
    result = compute_drift(DRIFT_OLD, DRIFT_OLD)
    assert result['identical'] is True
    assert result['added'] == 0
    assert result['removed'] == 0
    assert result['lines'] == []


def test_drift_two_line_change():
    result = compute_drift(DRIFT_OLD, DRIFT_NEW)
    assert result['identical'] is False
    assert result['added'] == 2, f"added={result['added']}, expected 2"
    assert result['removed'] == 2, f"removed={result['removed']}, expected 2"
    added = [ln['text'] for ln in result['lines'] if ln['kind'] == 'add']
    removed = [ln['text'] for ln in result['lines'] if ln['kind'] == 'remove']
    assert added == ['ntp server 198.51.100.10', 'logging host 198.51.100.50']
    assert removed == ['ntp server 192.0.2.10', 'logging host 192.0.2.50']
    # No ---/+++ file headers leak into the line list.
    assert all(not ln['text'].startswith(('---', '+++')) for ln in result['lines'])


def test_drift_direction_old_to_new():
    """old -> new: a line only in *new* is an addition, not a removal."""
    result = compute_drift("a\nb\n", "a\nb\nc\n")
    assert result['added'] == 1
    assert result['removed'] == 0


def test_drift_empty_inputs():
    assert compute_drift('', '')['identical'] is True
    result = compute_drift('', DRIFT_OLD)
    assert (result['added'], result['removed']) == (4, 0)


def test_drift_line_endings_ignored():
    assert compute_drift(DRIFT_OLD, DRIFT_OLD.replace('\n', '\r\n'))['identical'] is True


def test_limit_drift_reports_reordered_lines_as_change():
    """The same lines in a different order are reported as removed and added."""
    reordered = '\n'.join(reversed(DRIFT_OLD.splitlines())) + '\n'
    result = compute_drift(DRIFT_OLD, reordered)
    assert result['identical'] is False
    assert result['added'] == result['removed'] and result['added'] > 0


# ---------------------------------------------------------------------------
# Built-in runner (no third-party dependency)
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    import traceback

    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith('test_') and callable(obj)]

    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception:
            failures += 1
            print(f'FAIL {name}')
            print('     ' + traceback.format_exc().replace('\n', '\n     ').rstrip())
        else:
            print(f'PASS {name}')

    print()
    print(f'{len(tests) - failures}/{len(tests)} passed'
          + (f', {failures} FAILED' if failures else ''))
    raise SystemExit(1 if failures else 0)
