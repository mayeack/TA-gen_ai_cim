#!/usr/bin/env python3
# encoding=utf-8
"""
show_postdeploy.py - Configure a Splunk Show / Splunk Cloud stack for the
Cisco AI Defense -> ES agentic SOC demo.

Dev-only tooling. package.sh excludes tools/, so this never ships inside the
TA tarball. Install TA-gen_ai_cim first, then run this.

The TA seeds Mission Control on its own: the shipped search "GenAI - ES - Seed
Response Plan and SOAR Binding" runs `| genaiseedes` hourly and on startup.
This script exists for the demo-specific extras and for doing the same seeding
immediately, from the outside, with explicit credentials:

  1. create the gen_ai_log index                 (Cloud apps cannot ship indexes.conf)
  2. create a HEC token for DemoBot              (and print it)
  3. enable the three AI Governance detections   (the primary correlation rule
                                                  ships enabled as of v1.6.2; the
                                                  other two ship disabled)
  4. seed the AI Incident Response Plan          (missioncontrol namespace; SOAR
                                                  task actions bound when SOAR
                                                  credentials are given)
  5. no investigation type - assign the plan     (Mission Control's API cannot
     to one in the ES UI                          delete a seeded type)
  6. create the AI findings queue                (missioncontrol namespace)
  7. turn the Triage agent on for those rules    (missioncontrol namespace)
  8. tune demo timing                            (incl. an ES-owned search)
  9. verify and report
 10. install the simulated "MedAdvice Identity     (paired SOAR, needs SOAR creds)
     Provider" SOAR app from soar_apps
 11. configure its asset "medadvice_idp"           (paired SOAR)
 12. list competing identity assets (read-only)    (paired SOAR)
 13. smoke-test the app on a scratch container     (paired SOAR, opt-in flag)
 14. add gen_ai_log to the default search indexes  (roles belong to Splunk and
     of admin, ess_admin and ess_analyst            ES, so never in default/)

Steps 4, 6, 7 and 10-12 are the same code the TA runs in-product
(bin/genai_es_seed.py); this script only supplies the transports. SOAR steps run
first so that step 4 can translate each task's suggestions.soar_binding[] into
real suggestions.actions[] (app/asset ids are tenant-specific). Without SOAR
credentials the binding is dropped and any actions/playbooks already on the live
record are preserved per task.

Idempotent: re-running updates in place rather than duplicating.

Usage:
    export SPLUNK_ADMIN_PASSWORD='...'
    export SOAR_PASSWORD='...'            # or SOAR_AUTH_TOKEN
    python3 show_postdeploy.py --stack https://esp-shw-xxxx.splunkcloud.com \\
        [--acs-token <token>] [--username admin] [--keep-risk-timing] \\
        [--soar-url https://sor-xxxx.soar.splunkcloud.com] [--soar-username u] \\
        [--soar-app-tgz soar_apps/medadvice_idp.tgz] [--soar-smoke-test] \\
        [--soar-only] [--skip-triage] [--route-findings-to-queue] [--dry-run]

AI Trust Lab 5 ("Verify: Cisco Identity Intelligence"), one run per room stack
after the run above (tools/lab5_steps.py documents each step):

    export SPLUNK_ADMIN_PASSWORD='...' SPLUNK_ACS_TOKEN='...' SOAR_PASSWORD='...'
    export DUO_IDENTITY_OPS_API_HOST='api-XXXXXXXX.duosecurity.com'
    export DUO_IDENTITY_OPS_IKEY='...' DUO_IDENTITY_OPS_SKEY='...'   # never argv
    python3 show_postdeploy.py --stack <url> --soar-url <url> --lab5 \\
        --lab5-victim avery.kim --lab5-room <workshop>-<room> --out stack.json
    python3 show_postdeploy.py --stack <url> --soar-url <url> --lab5-teardown

--out PATH writes the stack's HEC URL and tokens (gen_ai_log, and with --lab5
the CII backfill token) to a 0600 JSON file for the PseudoCo Assistant Lab 5
setup tool, and prints only their last 4 characters.

Staged assistant events (tools/staged_resend.py; tools/staged-resend-runbook.md
has the order, the checks and what cannot be undone). The PseudoCo Assistant
sends each event once, so a stack created after a scenario was staged never
receives that scenario's sign-ins and AI turns. Export them once from the
Splunk that holds them, review and approve the bundle, then copy it into each
stack after --out (and --duo) have run there:

    python3 staged_resend.py export --source https://<splunk>:8089 --host <host> \\
        --persona <persona> --from <ISO time> --to <ISO time> --bundle <bundle.json>
    python3 staged_resend.py review --bundle <bundle.json> [--approve <digest>]
    python3 staged_resend.py send --bundle <bundle.json> --stack <url> --hec-file stack.json
    python3 staged_resend.py verify --bundle <bundle.json> --stack <url>

Cisco Duo identity feed (TA-gen_ai_cim 1.9.0), one run per stack that polls Duo
(tools/duo_steps.py documents each step, D0-D8 and DT1-DT7):

    export SPLUNK_ADMIN_PASSWORD='...' SPLUNK_ACS_TOKEN='...'
    export DUO_LOG_FEED_API_HOST='api-XXXXXXXX.duosecurity.com' DUO_LOG_FEED_IKEY='...'
    export DUO_LOG_FEED_SKEY='...'          # or leave it unset and type it at the hidden prompt
    python3 show_postdeploy.py --stack <url> --duo --duo-poll-slot 0/5 --dry-run
    python3 show_postdeploy.py --stack <url> --duo-teardown --duo-purge-data

The Duo keys are the read-only Admin API application (Grant read log + Grant
resource - Read), never the Lab 5 Identity Ops keys. The secret key comes from
the environment variable named by --duo-skey-env or from a hidden prompt on a
terminal: never from argv, never from a file, and no part of it is printed.
--duo-auth-interval (seconds or cron) or --duo-poll-slot K/N says how often this
stack polls; it has no default, because it depends on how many stacks poll one
Duo tenant. The users snapshot (--duo-with-users) and the identity lookup search
(--duo-with-lookup-gen) are opt-in. A Duo run verifies the stack's certificate
on :8089 before it sends anything; --duo-ca-file PATH adds the CA that signed
it when it is not a public one, and --duo-no-tls-verify switches verification
off and says so. The other modes of this script do not verify it.

Steps 1-2 need ACS (Splunk Cloud only). Supply --acs-token, or pass
--skip-acs and create the index and HEC token by hand. Steps 3-9 use the
splunkd REST API on :8089. Steps 10-13 use the SOAR REST API (basic auth or
ph-auth-token) and are skipped without --soar-url plus a credential;
--soar-only runs nothing else (no --stack needed).

VERIFICATION STATUS: steps 3, 4 and 8 use endpoints confirmed against a live ES
8.6 stack. Steps 5, 6 and 7 were corrected against the missioncontrol source of
truth - the Python data models and REST handlers, not collections.conf, which
only declares scalar types and omits nested objects. Steps 1 and 2 are built
from Splunk's documented ACS API and were NOT executed end-to-end. Step 7 is a
no-op without the Triage agent entitlement and reports SKIP rather than a
misleading OK. Steps 10-13 were executed end-to-end against a SOAR Cloud 8.6.0
tenant paired with ES 8.6 (2026-09-03). The task-action record shape written by
step 4 was validated against the missioncontrol Action model. Run with
--dry-run first and read the per-step report.

Copyright 2026 Splunk Inc.
Licensed under Apache License 2.0
"""

import argparse
import fnmatch
import json
import os
import re
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
APP_ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(APP_ROOT, 'bin'))

import genai_es_seed as seed  # noqa: E402  (shared with the | genaiseedes command)
import lab5_steps as lab5  # noqa: E402  (AI Trust Lab 5, --lab5 / --lab5-teardown)
import duo_steps as duo  # noqa: E402  (Cisco Duo feed, --duo / --duo-teardown)

INDEX_NAME = 'gen_ai_log'
HEC_TOKEN_NAME = 'demobot-ai-defense'
HEC_SOURCETYPE = 'gen_ai:json'
APP_NAME = seed.APP_NAME
PRIMARY_DETECTION = seed.PRIMARY_DETECTION
DETECTIONS = [
    PRIMARY_DETECTION,
    'AI Governance - Prompt Injection Attempt Detected - Rule',
    'AI Governance - Prompt Injection Detected (GenAI Judge) - Rule',
]
# The committed, ready-to-upload package. Optional: the seeding core packages
# soar_apps/medadvice_idp/ in memory when this file is absent.
SOAR_APP_TGZ = os.path.join(APP_ROOT, 'soar_apps', 'medadvice_idp.tgz')
SMOKE_TEST_USER = 't.nguyen'

# Demo timing. Since 1.7.1 these equal the shipped defaults: the rule fires only
# for an actor with an injection in the last 5 minutes and suppresses that actor
# for 10, so every spray raises exactly one finding. They are still written
# because earlier versions of this script set alert.suppress = 0 and earliest
# -15m in local/, which masks default/ and turns every spray into a finding per
# minute; writing the new values is what converges such a stack.
DEMO_TIMING = {
    'cron_schedule': '*/1 * * * *',
    'dispatch.earliest_time': '-24h',
    'dispatch.latest_time': 'now',
    'alert.suppress': '1',
    'alert.suppress.fields': 'actor',
    'alert.suppress.period': '600s',
}

# The ES Triage agent's searches carry no index=, so they run against the
# analyst role's default search indexes - main and os on ES. Without gen_ai_log
# there they return nothing and the agent's verdicts drift to Benign / False
# Positive. Role definitions belong to Splunk and ES, not to this TA, so the
# change is made per stack here and never shipped in default/authorize.conf.
TRIAGE_ROLES = ('admin', 'ess_admin', 'ess_analyst')

# Owned by SA-ThreatIntelligence, not by this TA - conf layering cannot reach
# it, which is the whole reason this script exists.
RISK_RULE = 'Risk - 24 Hour Risk Threshold Exceeded - Rule'
RISK_RULE_APP = 'SA-ThreatIntelligence'
RISK_RULE_TIMING = {
    'cron_schedule': '*/1 * * * *',
    'dispatch.latest_time': 'now',
}


def summary(rep):
    counts = {}
    for status, _, _ in rep.rows:
        counts[status] = counts.get(status, 0) + 1
    print('\n' + '=' * 72)
    print('SUMMARY: {} ok, {} skipped, {} failed'.format(
        counts.get('OK', 0), counts.get('SKIP', 0), counts.get('FAIL', 0)))
    for status, step, detail in rep.rows:
        if status != 'OK':
            print('  {}: {}{}'.format(status, step, ' - ' + detail if detail else ''))
    print('=' * 72)
    return counts.get('FAIL', 0)


def stack_endpoints(stack):
    """(host, stack name, splunkd URL) for --stack. The management port is 8089
    unless --stack names another one, which is how a dev Splunk on this machine
    is reached (https://localhost:8090). ACS and the HEC URL are built from the
    stack name and never use that port. Raises ValueError on a port that is not
    a number; the value is not repeated."""
    text = str(stack or '').strip().rstrip('/')
    netloc = urllib.parse.urlparse(text).netloc or text
    host, _, port = netloc.partition(':')
    if not host or (port and not port.isdigit()):
        raise ValueError('--stack must be a host name or URL, with at most a numeric port')
    return host, host.split('.')[0], 'https://{}:{}'.format(host, port or '8089')


class AcsClient(object):
    """Admin Config Service - addresses a stack by name, Bearer token."""

    def __init__(self, stack_name, token, dry_run=False):
        self.stack_name = stack_name
        self.token = token
        self.dry_run = dry_run
        self.base = 'https://admin.splunk.com'
        self.ctx = seed._ssl_context(True)

    def call(self, path, method='GET', data=None, timeout=120):
        if not self.token:
            return None, 'no ACS token supplied'
        url = '{}/{}/adminconfig/v2{}'.format(self.base, self.stack_name, path)
        headers = {'Authorization': 'Bearer {}'.format(self.token),
                   'Content-Type': 'application/json'}
        payload = json.dumps(data).encode('utf-8') if data is not None else None
        if self.dry_run and method != 'GET':
            print('       DRY-RUN {} {}'.format(method, url))
            print('       DRY-RUN body: {}'.format(json.dumps(data)))
            return 200, '{}'
        return seed.http_request(self.ctx, url, method=method, data=payload,
                                 headers=headers, timeout=timeout)


# --- Splunk-only steps -------------------------------------------------------

def step_index(acs, rep, skip_acs):
    label = '1. index {}'.format(INDEX_NAME)
    if skip_acs:
        rep.skip(label, 'ACS skipped - create the index manually')
        return
    code, text = acs.call('/indexes', 'GET')
    if code is None:
        rep.skip(label, text)
        return
    if code == 200 and INDEX_NAME in text:
        rep.ok(label, 'already exists')
        return
    code, text = acs.call('/indexes', 'POST', {
        'name': INDEX_NAME, 'datatype': 'event', 'searchableDays': 90})
    if code in (200, 201, 202):
        rep.ok(label, 'created (may take ~minutes)')
    else:
        rep.fail(label, 'HTTP {} {}'.format(code, str(text)[:200]))


def step_hec(acs, rep, skip_acs, out, sleep=time.sleep, wait_seconds=300):
    """Finds or creates the stack's HEC token and puts its value in `out`.
    ACS returns the value beside `spec`, and only from a GET: the create
    answers 202 with the name alone, and the token exists a little later."""
    label = '2. HEC token'
    if skip_acs:
        rep.skip(label, 'ACS skipped - create the token manually')
        return
    state, token, detail = lab5.read_hec_token(acs, HEC_TOKEN_NAME)
    if state == 'unavailable':
        rep.skip(label, detail)
        return
    if state == 'present':
        out['hec_token'] = token
        rep.ok(label, 'already exists ({})'.format(HEC_TOKEN_NAME))
        return
    if state != 'absent':
        rep.fail(label, detail or state)
        return
    code, text = acs.call('/inputs/http-event-collectors', 'POST', {
        'name': HEC_TOKEN_NAME, 'defaultIndex': INDEX_NAME,
        'defaultSourcetype': HEC_SOURCETYPE, 'allowedIndexes': [INDEX_NAME],
        'disabled': False})
    if code not in (200, 201, 202):
        rep.fail(label, 'HTTP {} {}'.format(code, str(text)[:200]))
        return
    if getattr(acs, 'dry_run', False):
        rep.ok(label, 'would be created ({})'.format(HEC_TOKEN_NAME))
        return
    token, state, detail = lab5.wait_hec_token(acs, HEC_TOKEN_NAME, sleep=sleep, wait_seconds=wait_seconds)
    if not token:
        rep.fail(label, 'created ({}), but ACS returned no value for it within {} s ({}); run again to read it'.format(
            HEC_TOKEN_NAME, wait_seconds, detail or state))
        return
    out['hec_token'] = token
    rep.ok(label, 'created ({})'.format(HEC_TOKEN_NAME))


def saved_search_path(app, name):
    return '/servicesNS/nobody/{}/saved/searches/{}'.format(app, urllib.parse.quote(name, safe=''))


def step_enable_detections(splunkd, rep):
    for name in DETECTIONS:
        code, text = splunkd.call(saved_search_path(APP_NAME, name), 'POST', {'disabled': '0'})
        label = '3. enable "{}"'.format(name[:52])
        if code in (200, 201):
            rep.ok(label)
        elif code == 404:
            rep.fail(label, 'not found - is TA-gen_ai_cim installed?')
        else:
            rep.fail(label, 'HTTP {} {}'.format(code, text[:160]))


def step_timing(splunkd, rep, tune_risk_rule):
    code, text = splunkd.call(saved_search_path(APP_NAME, PRIMARY_DETECTION), 'POST', DEMO_TIMING)
    if code in (200, 201):
        rep.ok('8. demo timing on primary detection', 'cron */1, earliest -24h, suppress actor 600s')
    else:
        rep.fail('8. demo timing', 'HTTP {} {}'.format(code, text[:160]))
    if not tune_risk_rule:
        rep.skip('8. risk rule timing', '--keep-risk-timing set; expect a 10+ minute lag to the Finding')
        return
    code, text = splunkd.call(saved_search_path(RISK_RULE_APP, RISK_RULE), 'POST', RISK_RULE_TIMING)
    if code in (200, 201):
        rep.ok('8. risk rule timing', 'latest=now, cron */1 (was -10m@m, */5)')
    elif code == 404:
        rep.skip('8. risk rule timing', '{} not found'.format(RISK_RULE))
    else:
        rep.fail('8. risk rule timing', 'HTTP {} {}'.format(code, text[:160]))


def step_verify(splunkd, rep):
    seed.step_verify_plan_actions(splunkd, rep, label='9. verify plan actions')
    code, data = splunkd.get_json('{}/configs/conf-es_ai_settings/settings'.format(seed.MC_NS))
    if code == 200 and data:
        try:
            value = str(data['entry'][0]['content'].get('ai_triage_enabled'))
            if value in ('1', 'true', 'True'):
                rep.ok('9. verify ai_triage_enabled', value)
            else:
                rep.skip('9. verify ai_triage_enabled', 'is {} (entitlement or --skip-triage)'.format(value))
        except Exception as exc:
            rep.fail('9. verify ai_triage_enabled', str(exc))
    else:
        rep.fail('9. verify ai_triage_enabled', 'HTTP {}'.format(code))
    code, data = splunkd.get_json(saved_search_path(APP_NAME, PRIMARY_DETECTION))
    if code == 200 and data:
        try:
            content = data['entry'][0]['content']
            disabled = content.get('disabled')
            suppress = str(content.get('alert.suppress'))
            cron = content.get('cron_schedule')
            if disabled in (False, 0, '0'):
                rep.ok('9. verify primary detection', 'enabled, cron={}, suppress={}'.format(cron, suppress))
            else:
                rep.fail('9. verify primary detection', 'still disabled')
            period = str(content.get('alert.suppress.period'))
            if suppress in ('0', 'False', 'false'):
                rep.fail('9. verify suppression', 'OFF - every spray raises a finding per minute')
            elif period != DEMO_TIMING['alert.suppress.period']:
                rep.fail('9. verify suppression', 'period {} - expected {}; a long period makes repeat '
                         'sprays produce nothing'.format(period, DEMO_TIMING['alert.suppress.period']))
        except Exception as exc:
            rep.fail('9. verify primary detection', str(exc))
    else:
        rep.fail('9. verify primary detection', 'HTTP {}'.format(code))


def _as_list(value):
    """splunkd returns a one-element multivalue field as a bare string."""
    if not value:
        return []
    return [value] if isinstance(value, str) else list(value)


def step_role_default_indexes(splunkd, rep):
    """Append gen_ai_log to srchIndexesDefault on each triage role, keeping the
    role's existing defaults. Never widens srchIndexesAllowed: a role that cannot
    already search the index is reported, not granted access."""
    for role in TRIAGE_ROLES:
        label = '14. default search indexes for {}'.format(role)
        path = '/services/authorization/roles/{}'.format(urllib.parse.quote(role, safe=''))
        code, data = splunkd.get_json(path)
        if code == 404:
            rep.skip(label, 'role not present on this stack')
            continue
        try:
            content = data['entry'][0]['content']
        except (TypeError, KeyError, IndexError):
            rep.fail(label, 'HTTP {} - could not read the role'.format(code))
            continue

        defaults = _as_list(content.get('srchIndexesDefault'))
        if INDEX_NAME in defaults:
            rep.ok(label, 'already includes {}'.format(INDEX_NAME))
            continue
        allowed = _as_list(content.get('srchIndexesAllowed')) + \
            _as_list(content.get('imported_srchIndexesAllowed'))
        if not any(fnmatch.fnmatchcase(INDEX_NAME, pattern) for pattern in allowed):
            rep.fail(label, '{} is not in srchIndexesAllowed; grant search access first '
                            '(not done here)'.format(INDEX_NAME))
            continue
        code, text = splunkd.call(path, 'POST', {'srchIndexesDefault': defaults + [INDEX_NAME]})
        if code in (200, 201):
            rep.ok(label, ', '.join(defaults + [INDEX_NAME]))
        else:
            rep.fail(label, 'HTTP {} {}'.format(code, text[:160]))


# --- SOAR-only extras --------------------------------------------------------

def soar_run_action(soar, container_id, app, asset, action_name, action_type, params):
    payload = {
        'action': action_name, 'type': action_type,
        'name': 'show_postdeploy smoke test: {}'.format(action_name),
        'container_id': container_id, 'run_automation': False,
        'targets': [{'assets': [asset['name']], 'app_id': app['id'], 'parameters': [params]}],
    }
    code, data = soar.post('/rest/action_run', payload)
    if code != 200 or not isinstance(data, dict) or not data.get('success'):
        return None, 'HTTP {} {}'.format(code, str(data)[:200])
    record = soar.wait_action_run(data.get('action_run_id') or data.get('id'))
    return record, record.get('message') or record.get('status')


def step_soar_smoke_test(soar, rep, app, asset):
    """test connectivity / get user / disable user for t.nguyen on a scratch
    container, then close it. Proves the app answers before the workshop does."""
    label = '13. SOAR smoke test'
    if soar.dry_run:
        rep.ok(label, 'dry-run - would run test connectivity / get user / disable user '
                      'for {} on a scratch container'.format(SMOKE_TEST_USER))
        return
    if not (app and asset and asset.get('id') and app.get('id')):
        rep.skip(label, 'app/asset not available')
        return
    code, data = soar.post('/rest/container', {
        'name': 'MedAdvice IdP smoke test {}'.format(time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())),
        'label': 'events', 'severity': 'low',
        'description': ('Scratch container created by tools/show_postdeploy.py to verify '
                        'the simulated MedAdvice identity provider. Safe to delete.'),
        'tags': ['genai', 'workshop', 'smoke-test'],
    })
    if code != 200 or not isinstance(data, dict) or not data.get('id'):
        rep.fail(label, 'could not create scratch container: HTTP {} {}'.format(code, str(data)[:160]))
        return
    container_id = data['id']
    actions = soar.app_actions(app['id'])
    for action_name, params in (('test connectivity', {}),
                                ('get user', {'username': SMOKE_TEST_USER}),
                                ('disable user', {'username': SMOKE_TEST_USER,
                                                  'reason': 'show_postdeploy smoke test'})):
        row = '13. {} {}'.format(action_name, params.get('username', '')).rstrip()
        action_type = (actions.get(action_name) or {}).get('type') or 'generic'
        record, message = soar_run_action(soar, container_id, app, asset, action_name, action_type, params)
        if record and record.get('status') == 'success':
            rep.ok(row, str(message)[:120])
        else:
            rep.fail(row, str(message)[:200])
    soar.post('/rest/container/{}'.format(container_id), {'status': 'closed'}, quiet=True)
    rep.ok(label, 'scratch container {} closed'.format(container_id))


class Parser(argparse.ArgumentParser):
    """argparse repeats what it could not use, and one such token could be a
    secret typed where it does not belong: after a mistaken option, or glued
    to a flag that takes no value (--duo-rotate-key=<key> is the natural slip
    when rotating). So nothing that came from argv is printed but what is
    shaped like an option name. Three cases, and a rule for the rest:
      * unknown arguments: the option names, cut at any "=", never a value;
      * a value given to a flag that takes none ("ignored explicit argument
        '<value>'"): the flag's name only;
      * abbreviations are off (allow_abbrev=False), so "--duo-p=<value>" is an
        unknown argument and never an "ambiguous option: <token>" message;
      * any other message loses everything in quotes and everything after an
        "=" before it is printed."""

    def error(self, message):
        hidden = '(values are not repeated here: a secret never belongs on the command line)'
        if message.startswith('unrecognized arguments'):
            names = sorted(set(token.split('=', 1)[0] for token in message.split(': ', 1)[-1].split()
                               if re.match(r'^--[a-z][a-z0-9-]*(=|$)', token)))
            message = 'unrecognized arguments{} {}. See --help'.format(': ' + ' '.join(names) if names else '', hidden)
        elif 'ignored explicit argument' in message:
            name = re.match(r'^argument (--?[A-Za-z][A-Za-z0-9-]*)', message)
            message = 'argument {}: takes no value {}. See --help'.format(name.group(1) if name else '(a flag)',
                                                                         hidden)
        else:
            message = re.sub(r'\'[^\']*\'|"[^"]*"', '(not repeated)', message)
            message = re.sub(r'=\S+', '=(not repeated)', message)
        super(Parser, self).error(message)


def build_parser():
    parser = Parser(description='Configure a Splunk Show stack for the AI Defense demo.', allow_abbrev=False)
    parser.add_argument('--stack', help='Stack URL, e.g. https://esp-shw-xxx.splunkcloud.com '
                                        '(required unless --soar-only). splunkd is reached on port 8089 '
                                        'unless the URL names another port, which is how a dev Splunk on '
                                        'this machine is addressed (https://localhost:8090, with --skip-acs)')
    parser.add_argument('--username', default='admin')
    parser.add_argument('--password', default=os.environ.get('SPLUNK_ADMIN_PASSWORD'),
                        help='Defaults to $SPLUNK_ADMIN_PASSWORD')
    parser.add_argument('--acs-token', default=os.environ.get('SPLUNK_ACS_TOKEN'),
                        help='Defaults to $SPLUNK_ACS_TOKEN')
    parser.add_argument('--skip-acs', action='store_true', help='Skip index and HEC creation')
    parser.add_argument('--keep-risk-timing', action='store_true',
                        help='Leave the ES risk rule alone (keeps its 10m lag)')
    parser.add_argument('--skip-triage', action='store_true',
                        help='Do not turn on ES AI triage for the primary detection')
    parser.add_argument('--route-findings-to-queue', action='store_true',
                        help='Route AI Governance findings to the AI Findings queue instead of the '
                             'Analyst Queue (grant analyst roles access to that queue in ES first)')
    parser.add_argument('--dry-run', action='store_true', help='Print writes without making them')
    group = parser.add_argument_group('paired SOAR (steps 10-13, optional)')
    group.add_argument('--soar-url', default=os.environ.get('SOAR_URL'), help='Defaults to $SOAR_URL')
    group.add_argument('--soar-username', default=os.environ.get('SOAR_USERNAME', 'soar_local_admin'))
    group.add_argument('--soar-password', default=os.environ.get('SOAR_PASSWORD'),
                       help='Defaults to $SOAR_PASSWORD')
    group.add_argument('--soar-token', default=os.environ.get('SOAR_AUTH_TOKEN'),
                       help='ph-auth-token; defaults to $SOAR_AUTH_TOKEN')
    group.add_argument('--soar-app-tgz', default=SOAR_APP_TGZ if os.path.exists(SOAR_APP_TGZ) else None,
                       help='Built app package (default: soar_apps/medadvice_idp.tgz when '
                            'present; otherwise the shipped source is packaged in memory)')
    group.add_argument('--soar-smoke-test', action='store_true',
                       help='Run test connectivity / get user / disable user for {} on a scratch '
                            'container'.format(SMOKE_TEST_USER))
    group.add_argument('--soar-only', action='store_true', help='Run only the SOAR steps')
    group.add_argument('--skip-soar', action='store_true', help='Skip the SOAR steps')
    group = parser.add_argument_group('AI Trust Lab 5 (one run per room stack)')
    group.add_argument('--lab5', action='store_true',
                       help='Run only the Lab 5 steps L1-L9 (see tools/lab5_steps.py)')
    group.add_argument('--lab5-teardown', action='store_true',
                       help='Reverse --lab5: disable the rule, input and seed switch, delete the '
                            'pseudoco_identity asset and its Duo secret')
    group.add_argument('--lab5-victim', help="The room's victim persona (e.g. avery.kim); never an l5-* account")
    group.add_argument('--lab5-room', default='', help='Room label recorded on the SOAR asset')
    parser.add_argument('--out', help='Write the HEC URL and token(s) to this 0600 JSON file instead of '
                                      'printing the token')
    # Every --duo-* value is a plain string checked in tools/duo_steps.py, whose
    # messages never repeat the value: argparse's own type= and choices= do.
    group = parser.add_argument_group(
        'Cisco Duo identity feed (one run per stack that polls Duo; keys from ${}, ${} and ${} or a '
        'prompt, never from argv)'.format(duo.ENV_HOST, duo.ENV_IKEY, duo.ENV_SKEY))
    group.add_argument('--duo', action='store_true',
                       help='Run only the Duo feed steps D0-D8 (see tools/duo_steps.py)')
    group.add_argument('--duo-teardown', action='store_true',
                       help='Reverse --duo; needs --duo-purge-data or --duo-keep-data. Pass the same '
                            '--duo-attendee-role the setup was given: only the roles named are changed (any other '
                            'role that still lists index duo is reported)')
    group.add_argument('--duo-auth-interval', metavar='SECONDS|CRON',
                       help='How often this stack reads the Duo authentication log: seconds (120 or more) or a '
                            'five-field cron schedule. No default')
    group.add_argument('--duo-poll-slot', metavar='K/N',
                       help='Instead of --duo-auth-interval: this is stack K (from 0) of the N stacks polling '
                            'one Duo tenant; it polls every N minutes, K minutes past, so the stacks never '
                            'share a minute. N is one of {}'.format(', '.join(str(p) for p in duo.POLL_SLOT_PERIODS)))
    group.add_argument('--duo-users-interval', metavar='SECONDS', default=str(duo.DEFAULT_USERS_INTERVAL),
                       help='Seconds between users snapshots (default %(default)s, at least {})'.format(
                           duo.MIN_USERS_INTERVAL))
    group.add_argument('--duo-lookback-hours', metavar='HOURS', default=str(duo.DEFAULT_LOOKBACK_HOURS),
                       help='How far back the first poll reads (default %(default)s = 30 days, at most 4320)')
    group.add_argument('--duo-attendee-role', metavar='ROLE[,ROLE]', default=duo.ATTENDEE_ROLE,
                       help="Role(s) given search access to index duo by --duo, and losing it again with "
                            "--duo-teardown (default %(default)s; '' for none)")
    group.add_argument('--duo-skey-env', metavar='NAME', default=duo.ENV_SKEY,
                       help='NAME of the environment variable that holds the Duo secret key (default '
                            '%(default)s). Unset on a terminal: a hidden prompt')
    group.add_argument('--duo-rotate-key', action='store_true',
                       help='Replace the API hostname, integration key and secret key of an existing account')
    group.add_argument('--duo-reset-checkpoint', action='store_true',
                       help='Drop a checkpoint left by an earlier input when index duo is empty, so the first '
                            'poll reads --duo-lookback-hours again')
    group.add_argument('--duo-with-users', action='store_true',
                       help='Also create the users input: it indexes the user list of the whole Duo tenant '
                            '(names, email addresses, status). Off unless asked for')
    group.add_argument('--duo-with-lookup-gen', action='store_true',
                       help='Also enable "{}" (needs --duo-with-users). Off unless asked for'.format(
                           duo.LOOKUP_GEN))
    group.add_argument('--duo-force', action='store_true',
                       help='Create the inputs although a lab check failed (index retention, the rules)')
    group.add_argument('--duo-ca-file', metavar='PATH',
                       help='PEM file with the certificate of the CA that signed the certificate of the stack on '
                            ':8089, when that is not a public CA. It is trusted for the stack only, beside the '
                            'default roots (ACS stays on the default roots). SSL_CERT_FILE is not read')
    group.add_argument('--duo-no-tls-verify', action='store_true',
                       help='Do not verify the certificate of the stack on :8089. The Duo secret key and the '
                            'admin password then go to a server that was not authenticated; the run says so')
    group.add_argument('--duo-purge-data', action='store_true',
                       help='With --duo-teardown: also delete index duo and the input checkpoints')
    group.add_argument('--duo-keep-data', action='store_true',
                       help='With --duo-teardown: keep index duo and the input checkpoints')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.stack:
        try:
            stack_endpoints(args.stack)
        except ValueError as exc:
            print('ERROR: {}.'.format(exc), file=sys.stderr)
            return 2
    modes = [name for name, on in (('--duo', args.duo), ('--duo-teardown', args.duo_teardown),
                                   ('--lab5', args.lab5), ('--lab5-teardown', args.lab5_teardown)) if on]
    if len(modes) > 1 and (args.duo or args.duo_teardown):
        print('ERROR: {} are separate runs.'.format(' and '.join(modes)), file=sys.stderr)
        return 2
    if args.duo or args.duo_teardown:
        return run_duo(args)
    if args.lab5 or args.lab5_teardown:
        return run_lab5(args)

    soar_wanted = bool(args.soar_url) and not args.skip_soar
    soar_cred = bool(args.soar_token or args.soar_password)
    if args.soar_only and not (args.soar_url and soar_cred):
        print('ERROR: --soar-only needs --soar-url and $SOAR_PASSWORD / $SOAR_AUTH_TOKEN.', file=sys.stderr)
        return 2
    if not args.soar_only:
        if not args.stack:
            print('ERROR: --stack is required (or pass --soar-only).', file=sys.stderr)
            return 2
        if not args.password:
            print('ERROR: no password. Set $SPLUNK_ADMIN_PASSWORD or pass --password.', file=sys.stderr)
            return 2

    rep = seed.Reporter(echo=print)
    out = {}
    print('Mode    : {}'.format('DRY RUN' if args.dry_run else 'apply'))

    # --- SOAR first, so step 4 can bind task actions to real ids -----------
    soar = soar_app = soar_asset = None
    if soar_wanted and soar_cred:
        soar = seed.SoarDirect(args.soar_url, args.soar_username, args.soar_password,
                               token=args.soar_token, dry_run=args.dry_run, echo=print)
        if not soar.paired():
            print('ERROR: cannot reach SOAR {}'.format(soar.base), file=sys.stderr)
            return 2
        print('SOAR    : {} (v{})'.format(soar.base, soar.version))
        print('-' * 72)
        tgz = None
        if args.soar_app_tgz and os.path.exists(args.soar_app_tgz):
            with open(args.soar_app_tgz, 'rb') as handle:
                tgz = handle.read()
        soar_app, soar_asset = seed.step_soar_simulator(soar, rep, install=True, tgz_bytes=tgz,
                                                        label='10-11. SOAR simulator')
        seed.step_competing_idp_assets(soar, rep, label='12. competing identity assets')
        if args.soar_smoke_test:
            step_soar_smoke_test(soar, rep, soar_app, soar_asset)
        else:
            rep.skip('13. SOAR smoke test', 'pass --soar-smoke-test to run it')
    elif soar_wanted:
        print('WARNING: --soar-url given without $SOAR_PASSWORD / $SOAR_AUTH_TOKEN - SOAR steps skipped.',
              file=sys.stderr)
        rep.skip('10-13. SOAR steps', 'no SOAR credential')
    else:
        rep.skip('10-13. SOAR steps', 'no --soar-url; response plan keeps the actions already on the live record')

    if args.soar_only:
        return 1 if summary(rep) else 0

    host, stack_name, mgmt = stack_endpoints(args.stack)
    splunkd = seed.Splunkd(mgmt, username=args.username,
                           password=args.password, verify=False, dry_run=args.dry_run, echo=print)
    skip_acs = args.skip_acs or not args.acs_token
    acs = AcsClient(stack_name, args.acs_token, dry_run=args.dry_run)

    print('Stack   : {}'.format(host))
    print('Mgmt    : {}'.format(splunkd.mgmt))
    print('ACS     : {}'.format('skipped' if skip_acs else stack_name))
    print('-' * 72)

    code, data = splunkd.get_json('/services/server/info')
    if code != 200:
        print('ERROR: cannot reach {} (HTTP {})'.format(splunkd.mgmt, code), file=sys.stderr)
        return 2
    try:
        print('Connected to Splunk {}\n'.format(data['entry'][0]['content'].get('version')))
    except Exception:
        print('Connected.\n')

    step_index(acs, rep, skip_acs)
    step_hec(acs, rep, skip_acs, out)
    step_enable_detections(splunkd, rep)
    step_role_default_indexes(splunkd, rep)
    binder = soar if (soar_app and soar_asset) else None
    seed.step_response_plan(splunkd, rep, binder, label='4. response plan')
    rep.skip('5. investigation type', 'not seeded; assign the plan to an investigation type in ES')
    seed.step_queue(splunkd, rep, label='6. queue', route=args.route_findings_to_queue)
    if args.skip_triage:
        rep.skip('7. triage agent', '--skip-triage set')
    else:
        seed.step_triage_agent(splunkd, rep, label='7. triage agent')
    step_timing(splunkd, rep, not args.keep_risk_timing)
    step_verify(splunkd, rep)

    failures = summary(rep)

    if out.get('hec_token') and args.out:
        lab5.write_out(args.out, {'hec_url': 'https://http-inputs-{}.splunkcloud.com/services/collector/event'.format(
            stack_name), 'hec_token': out['hec_token'], 'index': INDEX_NAME, 'sourcetype': HEC_SOURCETYPE})
        print('\nHEC URL and token ({}) written to {} (mode 0600).'.format(lab5.last4(out['hec_token']), args.out))
        print('To copy staged assistant events into this stack (tools/staged-resend-runbook.md):\n'
              '  python3 tools/staged_resend.py send --bundle <bundle.json> --stack {} --hec-file {}'.format(
                  args.stack, args.out))
    elif out.get('hec_token'):
        print('\nPoint DemoBot at:')
        print('  URL   : https://http-inputs-{}.splunkcloud.com/services/collector/event'.format(stack_name))
        print('  Token : {}'.format(out['hec_token']))
        print('  Index : {}   Sourcetype: {}'.format(INDEX_NAME, HEC_SOURCETYPE))
        print('\n  Use /services/collector/event with an explicit "time" - NOT /raw.')
    elif not skip_acs:
        print('\nNo HEC token returned; create one manually and point DemoBot at it.')

    print('\nDemo loop: spray -> detection fires within 60s -> Finding -> '
          'triage dispatch polls every 30s.\nExpect roughly 60-90 seconds end to end, not 30.')
    return 1 if failures else 0


def run_lab5(args):
    """--lab5 / --lab5-teardown for one room stack (tools/lab5_steps.py)."""
    if not args.stack or not args.password:
        print('ERROR: --lab5 needs --stack and $SPLUNK_ADMIN_PASSWORD.', file=sys.stderr)
        return 2
    victim = None
    if args.lab5:
        victim, problem = lab5.validate_victim(args.lab5_victim)
        if problem:
            print('ERROR: --lab5-victim: {}.'.format(problem), file=sys.stderr)
            return 2
    rep = seed.Reporter(echo=print)
    out = {}
    print('Mode    : {} ({})'.format('DRY RUN' if args.dry_run else 'apply',
                                    'Lab 5 teardown' if args.lab5_teardown else 'Lab 5 setup'))
    host, stack_name, mgmt = stack_endpoints(args.stack)
    splunkd = seed.Splunkd(mgmt, username=args.username,
                           password=args.password, verify=False, dry_run=args.dry_run, echo=print)
    code, _ = splunkd.get_json('/services/server/info')
    if code != 200:
        print('ERROR: cannot reach {} (HTTP {})'.format(splunkd.mgmt, code), file=sys.stderr)
        return 2
    soar = None
    if args.soar_url and (args.soar_token or args.soar_password) and not args.skip_soar:
        soar = seed.SoarDirect(args.soar_url, args.soar_username, args.soar_password,
                               token=args.soar_token, dry_run=args.dry_run, echo=print)
        if not soar.paired():
            print('ERROR: cannot reach SOAR {}'.format(soar.base), file=sys.stderr)
            return 2

    if args.lab5_teardown:
        lab5.step_lab5_switches(splunkd, rep, on=False, prefix='T1')
        lab5.step_delete_identity_asset(soar, rep)
        rep.skip('T3. Cisco Security Cloud CII input', 'delete it in the app (this unregisters the CII '
                 'webhook) and confirm the target is gone in Identity Intelligence before the stack is '
                 'destroyed')
        rep.skip('T4. CII API client', "revoke this stack's API client in Identity Intelligence")
        return 1 if summary(rep) else 0

    skip_acs = args.skip_acs or not args.acs_token
    acs = AcsClient(stack_name, args.acs_token, dry_run=args.dry_run)
    lab5.step_cii_index(acs, rep, skip_acs)
    lab5.step_cii_hec(acs, rep, skip_acs, out)
    lab5.step_security_cloud_floor(splunkd, rep)
    lab5.step_lab5_switches(splunkd, rep, on=True)
    lab5.step_lab5_roles(splunkd, rep)
    if soar is None:
        rep.skip('L6-L8. SOAR apps, asset, smoke test', 'no --soar-url / SOAR credential')
    else:
        sim_app, sim_asset = seed.step_soar_simulator(soar, rep, install=True,
                                                      label='L6. SOAR app MedAdvice Identity Provider')
        app = lab5.step_identity_app(soar, rep)
        creds, missing = lab5.duo_credentials()
        if missing:
            rep.fail('L7. SOAR asset pseudoco_identity', 'set {} in the environment'.format(', '.join(missing)))
            asset = None
        else:
            asset = lab5.step_identity_asset(soar, rep, app, victim, args.lab5_room, creds)
        lab5.step_identity_smoke(soar, rep, app, asset, victim, soar_run_action)
    lab5.step_identity_plan(splunkd, rep, soar)

    failures = summary(rep)
    if args.out:
        out.update({'stack': stack_name, 'cii_hec_url': 'https://http-inputs-{}.splunkcloud.com/services/collector/event'.format(stack_name)})
        lab5.write_out(args.out, out)
        print('\nLab 5 HEC details ({}) written to {} (mode 0600).'.format(
            lab5.last4(out.get('cii_hec_token')), args.out))
    print('\nNext, optional ({}): in the Cisco Security Cloud app, create the Identity Intelligence input '
          '(Webhook) into index {} and assign it to MFA Flood, Impossible Travel and Duo Sign In Threat '
          'Detected - BEFORE the takeover.'.format(lab5.WEBHOOK_OPTIONAL, lab5.CII_INDEX))
    return 1 if failures else 0


def run_duo(args, splunkd=None, acs=None, creds=None, sleep=time.sleep, clock=time.time):
    """--duo / --duo-teardown for one stack (tools/duo_steps.py). Everything
    argv carries is checked before the first request; the Duo secret key is
    not on argv and is read only by the step that sends it. Unlike the other
    modes, a Duo run verifies the stack's certificate unless told not to: the
    Duo secret key travels on that connection."""
    if not args.stack or not args.password:
        print('ERROR: --duo needs --stack and $SPLUNK_ADMIN_PASSWORD.', file=sys.stderr)
        return 2
    if args.out:
        print('ERROR: --out is not used by a Duo run: it writes no file, and the Duo keys are never written '
              'to one.', file=sys.stderr)
        return 2
    roles = tuple(part.strip() for part in (args.duo_attendee_role or '').split(',') if part.strip())
    settings = None
    try:
        if args.duo:
            if bool(args.duo_auth_interval) == bool(args.duo_poll_slot):
                raise ValueError('--duo needs exactly one of --duo-auth-interval and --duo-poll-slot: how '
                                 'often this stack polls Duo depends on how many stacks poll the same tenant')
            interval = duo.poll_slot(args.duo_poll_slot) if args.duo_poll_slot else args.duo_auth_interval
            settings = duo.Settings(interval, users_interval=args.duo_users_interval,
                                    lookback_hours=args.duo_lookback_hours, attendee_roles=roles,
                                    users_input=args.duo_with_users, lookup_gen=args.duo_with_lookup_gen,
                                    rotate_key=args.duo_rotate_key,
                                    reset_checkpoint=args.duo_reset_checkpoint, force=args.duo_force)
            creds = creds or duo.Credentials(skey_env=args.duo_skey_env)
        elif args.duo_purge_data == args.duo_keep_data:
            raise ValueError('--duo-teardown needs exactly one of --duo-purge-data (delete index duo and the '
                             'checkpoints; ACS may restart the stack) and --duo-keep-data')
        else:
            duo.Settings('300', attendee_roles=roles)       # the role names only
    except ValueError as exc:
        print('ERROR: {}.'.format(exc), file=sys.stderr)
        return 2
    verify = not args.duo_no_tls_verify
    ca_file = args.duo_ca_file
    if ca_file and not verify:
        print('ERROR: --duo-ca-file and --duo-no-tls-verify contradict each other: pass one of them.',
              file=sys.stderr)
        return 2
    if ca_file and not os.path.isfile(ca_file):
        # The value is not repeated: whatever was typed there is not a file.
        print('ERROR: --duo-ca-file does not name a file.', file=sys.stderr)
        return 2
    rep = seed.Reporter(echo=print)
    print('Mode    : {} ({})'.format('DRY RUN' if args.dry_run else 'apply',
                                    'Duo feed teardown' if args.duo_teardown else 'Duo feed setup'))
    host, stack_name, mgmt = stack_endpoints(args.stack)
    if splunkd is None:
        splunkd = seed.Splunkd(mgmt, username=args.username,
                               password=args.password, verify=verify, dry_run=args.dry_run, echo=print)
        if ca_file:
            # Loaded into this one context, explicitly. The environment is no way in:
            # Apple's Python (LibreSSL) ignores SSL_CERT_FILE, Splunk's launcher
            # overwrites it, and where it is read it REPLACES the default roots, which
            # ACS needs. This adds one CA for the stack and leaves ACS alone.
            try:
                splunkd.ctx.load_verify_locations(cafile=ca_file)
            except (OSError, ValueError):       # ssl.SSLError is an OSError
                print('ERROR: --duo-ca-file: no PEM certificate could be read from that file.', file=sys.stderr)
                return 2
    code, reply = splunkd.call('/services/server/info')
    if code != 200:
        if duo.certificate_refused(code, reply):
            print('ERROR: the certificate of {} did not verify{}, so nothing was sent. If a private CA signed it, '
                  'pass --duo-ca-file PATH with that CA\'s certificate (PEM). The SSL_CERT_FILE variable is not '
                  'a way in: this Python may ignore it. Only as a last resort, --duo-no-tls-verify goes on '
                  'without verification (the Duo secret key and the admin password then go to a server that '
                  'was not authenticated).'.format(
                      splunkd.mgmt, ' against the default roots and --duo-ca-file' if ca_file else ''),
                  file=sys.stderr)
        else:
            print('ERROR: cannot reach {} (HTTP {})'.format(splunkd.mgmt, code), file=sys.stderr)
        return 2
    skip_acs = args.skip_acs or not args.acs_token
    if acs is None:
        acs = AcsClient(stack_name, args.acs_token, dry_run=args.dry_run)
    print('Stack   : {}'.format(host))
    print('TLS     : {}'.format(
        ('the stack\'s certificate is verified' + (' (default roots and --duo-ca-file {})'.format(ca_file)
                                                   if ca_file else '')) if verify else
        'NOT VERIFIED (--duo-no-tls-verify): the Duo secret key and the admin password go to a server that '
        'was not authenticated'))
    print('ACS     : {}'.format('skipped' if skip_acs else stack_name))
    if args.duo_teardown:
        print('-' * 72)
        duo.teardown(splunkd, acs, rep, skip_acs, args.duo_purge_data, roles, sleep=sleep, clock=clock)
        return 1 if summary(rep) else 0
    for line in duo.scope_lines(settings):
        print(line)
    print('-' * 72)
    duo.setup(splunkd, acs, rep, creds, settings, skip_acs, sleep=sleep, clock=clock)
    failures = summary(rep)
    print('\nNext: the inputs poll within one interval and the first authentication poll reads the last '
          '{} h (up to 1000 events a run). Then check the stack with the searches in '
          'tools/lab5-identity-runbook.md ("T-1: is the staged Duo evidence in the stack?"), and run this '
          'again at any time: it changes nothing that is already right, and its step D8 says whether every '
          'burst and chain that is indexed was raised.'.format(settings.lookback_hours))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
