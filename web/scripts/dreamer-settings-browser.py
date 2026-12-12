"""Chromium checks against a non-mock static build; all HTTP APIs are fixtures.
ARTEX_TEST_URL=http://127.0.0.1:18956 python3 scripts/dreamer-settings-browser.py
"""
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import Error, expect, sync_playwright

results = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    for width in [375, 1440]:
        context = browser.new_context(viewport={'width': width, 'height': 900})
        context.add_init_script("localStorage.setItem('artex_token','x.eyJzdWIiOiJmaXh0dXJlIn0.x');localStorage.setItem('artex.locale','en')")
        flags = {'load_error': True, 'save_error': True, 'lost_response': False, 'hold': False}
        saved = {'1': False, '2': False}
        revisions = {'1': 0, '2': 0}
        writes, pending, errors = [], [], []

        def settings(task_id):
            return {'enabled': saved[task_id], 'revision': str(revisions[task_id]), 'passes_today': 2, 'input_tokens': 11, 'output_tokens': 13}

        def mock(route):
            path = urlparse(route.request.url).path.removeprefix('/api/')
            data = {}
            if path.endswith('/dreamer/settings'):
                task_id = path.split('/')[1]
                if route.request.method == 'PUT':
                    body = route.request.post_data_json
                    assert type(body.get('enabled')) is bool and set(body) == {'enabled', 'revision'}, body
                    writes.append((task_id, body['enabled']))
                    if flags['save_error']:
                        flags['save_error'] = False
                        route.fulfill(status=503, json={'error': 'fixture unavailable'})
                        return
                    if body['revision'] != str(revisions[task_id]):
                        route.fulfill(status=409, json={'error': 'settings changed'})
                        return
                    saved[task_id] = body['enabled']
                    revisions[task_id] += 1
                    if flags['lost_response']:
                        flags['lost_response'] = False
                        route.fulfill(status=503, json={'error': 'fixture response lost'})
                        return
                    if flags['hold']:
                        pending.append((route, settings(task_id)))
                        return
                elif flags['load_error']:
                    flags['load_error'] = False
                    route.fulfill(status=503, json={'error': 'fixture unavailable'})
                    return
                data = settings(task_id)
            elif route.request.method not in ['GET', 'HEAD']:
                raise AssertionError('Unexpected write: ' + path)
            elif path in ['tasks/1', 'tasks/2']:
                data = {'id': path[-1], 'name': 'Memory fixture', 'description': 'Review records', 'goal': 'Review records', 'status': 'paused', 'paused': True, 'created_at': '2026-01-01T00:00:00Z', 'created_unix': 1767225600, 'tokens': {'input_tokens': 0, 'output_tokens': 0, 'cache_read_tokens': 0, 'cache_write_tokens': 0}, 'findings': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}, 'llm_profile_ids': [], 'source_task_ids': [], 'company_ids': []}
            elif path == 'exploration/graph':
                node = {'id': '42', 'type': 'fact', 'origin': 'dreamer', 'state': 'confirmed', 'priority': 5,
                        'ts': '2026-01-01T00:00:00Z', 'payload': '{"summary":"Example note","provenance":"unverified"}'}
                data = {'nodes': [node], 'edges': []}
            elif path.endswith('profiles') or path in ['tasks', 'agents', 'task-categories']:
                data = []
            elif 'pending-summary' in path:
                data = {'total': 0, 'agents': []}
            route.fulfill(status=200, json=data)

        context.route('**/api/**', mock)
        page = context.new_page()
        page.on('pageerror', lambda e: errors.append(str(e)))
        detail = os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18956') + '/function/tasks/detail/?id=1&tab='
        page.goto(detail + 'dreamer', wait_until='domcontentloaded')
        panel = page.get_by_test_id('dreamer-settings')
        toggle = panel.get_by_role('switch', name='Enable Dreamer for this task')
        save = panel.get_by_role('button', name='Save', exact=True)
        reload = panel.get_by_role('button', name='Reload', exact=True)
        status = panel.get_by_test_id('dreamer-saved-status')

        expect(panel.get_by_role('alert')).to_have_text('Could not load Dreamer settings. Reload to retry.')
        expect(toggle).to_be_disabled()
        expect(save).to_be_disabled()
        assert not writes
        reload.click()
        expect(toggle).to_be_enabled()
        expect(toggle).not_to_be_checked()
        expect(toggle).to_have_accessible_description(re.compile(r'without further approval.*facts and intents remain'))
        expect(save).to_be_disabled()
        expect(status.get_by_text('Disabled', exact=True)).to_be_visible()
        expect(status).to_contain_text('Dreamer tokens: 11 input / 13 output')
        assert not writes  # Loading never enables the feature.

        toggle.click()
        save.click()
        expect(panel.get_by_role('alert')).to_have_text('Could not save Dreamer settings. Your change is still here.')
        expect(toggle).to_be_checked()
        expect(status.get_by_text('Disabled', exact=True)).to_be_visible()
        expect(save).to_be_enabled()
        flags['lost_response'] = True
        save.click()
        expect(status.get_by_text('Enabled', exact=True)).to_be_visible()
        expect(panel.get_by_role('alert')).to_have_count(0)
        expect(save).to_be_disabled()
        toggle.click()
        expect(save).to_be_enabled()
        toggle.click()
        reload.click()
        expect(toggle).to_be_checked()
        expect(toggle).to_be_enabled()

        # A failed refresh must not leave stale settings available for writes.
        flags['load_error'] = True
        reload.click()
        expect(panel.get_by_role('alert')).to_be_visible()
        expect(toggle).to_be_disabled()
        expect(save).to_be_disabled()
        reload.click()
        expect(toggle).to_be_enabled()
        toggle.click()
        flags['lost_response'] = flags['load_error'] = True
        save.click()
        expect(panel.get_by_role('alert')).to_be_visible()
        expect(status).to_have_count(0)
        expect(save).to_be_disabled()
        expect(toggle).to_be_disabled()
        reload.click()
        expect(status.get_by_text('Disabled', exact=True)).to_be_visible()
        expect(toggle).not_to_be_checked()

        box = panel.bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width + 1, box
        expect(panel.get_by_role('link', name='View Dreamer candidates')).to_have_attribute('href', '/function/tasks/detail/?id=1&tab=broadcast')

        # A different client enabled and disabled the feature since our last read.
        revisions['1'] += 2
        toggle.click()
        save.click()
        expect(panel.get_by_role('alert')).to_have_text('Dreamer settings changed elsewhere. Review the current setting before saving again.')
        expect(toggle).not_to_be_checked()
        expect(save).to_be_disabled()
        assert not saved['1']

        # A late write response belongs to the task that initiated it.
        flags['hold'] = True
        toggle.click()
        with page.expect_request('**/tasks/1/dreamer/settings'):
            save.click()
        expect(toggle).to_be_disabled()
        expect(reload).to_be_disabled()
        assert len(pending) == 1
        page.evaluate("history.pushState(null, '', '/function/tasks/detail/?id=2&tab=dreamer')")
        expect(toggle).to_be_enabled()
        expect(toggle).not_to_be_checked()
        expect(status.get_by_text('Disabled', exact=True)).to_be_visible()
        for route, body in pending:
            try:
                route.fulfill(status=200, json=body)
            except Error:
                pass  # Navigation may already have aborted the first task's request.
        expect(toggle).not_to_be_checked()
        expect(save).to_be_disabled()
        assert writes == [('1', True), ('1', True), ('1', False), ('1', True), ('1', True)], writes
        page.goto(detail + 'graph')
        page.get_by_text('Example note', exact=True).click()
        dialog = page.get_by_role('dialog')
        expect(dialog.get_by_text('Unverified', exact=True)).to_be_visible()
        expect(dialog.get_by_text('confirmed', exact=True)).to_have_count(0)
        assert not errors, errors
        results.append({'width': width, 'passed': True, 'checks': 'default off, load retry, failed-save edit retention, enable/disable persistence, stale refresh, conflicting edits, pending save, task switch, graph status, layout'})
        context.close()
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'dreamer-settings-browser-results.json')).write_text(json.dumps(results, indent=2))
print(json.dumps(results))
