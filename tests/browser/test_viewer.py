"""Offline acceptance test. Run with Selenium, Chromium and ChromeDriver."""
from pathlib import Path
from shutil import which
from tempfile import TemporaryDirectory
import unittest

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select

from open_edge.model import Config, Observation
from open_edge.report import publish
from open_edge.rules import Evaluation
from open_edge.store import Store


def candidate(host, **evidence):
    return Observation('example.test', host, 'discovery', '', 'found',
                       '2026-01-01T00:00:00Z', 'subfinder', evidence)


class ViewerTest(unittest.TestCase):
    def test_local_run_pages(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        output = Path(tmp.name)
        db = Store(output / 'history.sqlite3')
        self.addCleanup(db.close)
        config = Config.load('fixtures/config.toml')
        config.rules = {'enabled': ['WEB-001', 'TLS-001', 'DNS-001', 'TAKEOVER-001']}
        day = '2026-01-01'
        prior = db.start(day, config)
        old = candidate('old.example.test')
        db.collect(prior, [old], [])
        db.finalize(prior, [], 'success')
        run = db.start(day, config)
        a = candidate('api.dev.example.test', selected=False, sources=['<b>fixture</b>'])
        b = candidate('api.example.test')
        dns = Observation('example.test', b.host, 'dns', '', 'ok',
                          '2026-01-01T00:00:00Z', 'fixture', {
                              'a': {'rcode': 'NOERROR', 'values': ['192.0.2.1']},
                              'aaaa': {'rcode': 'NOERROR', 'values': []},
                              'cname': 'edge.example.test',
                              'public_ips': ['192.0.2.1']})
        db.collect(run, [b, a, dns], [{'name': 'discovery_gate', 'status': 'partial'}])
        db.finalize(run, [Evaluation('WEB-001', a.root, a.host, '443', 'unknown',
                                     '欠測', [a.id], {'previous_evidence': [old.id]}),
                          Evaluation('DNS-001', dns.root, dns.host, '', 'pass', '残存の証拠なし', [dns.id])], 'partial')
        other_config = Config.load('fixtures/config.toml')
        other_config.domains = ['other.example.test']
        other = db.start('2026-01-02', other_config)
        db.finalize(other, [], 'success')
        publish(db, output, '2026-01-02')

        options = webdriver.ChromeOptions()
        options.binary_location = which('chromium') or ''
        options.add_argument('--headless')
        browser = webdriver.Chrome(service=Service(which('chromedriver')), options=options)
        self.addCleanup(browser.quit)
        browser.get((output / 'reports/index.html').as_uri())
        self.assertIn('ドメイン一覧', browser.find_element(By.TAG_NAME, 'body').text)
        browser.find_element(By.PARTIAL_LINK_TEXT, 'other.example.test').click()
        self.assertIn(other, browser.find_element(By.TAG_NAME, 'body').text)
        self.assertNotIn(run, browser.find_element(By.TAG_NAME, 'body').text)
        browser.find_element(By.LINK_TEXT, 'トップに戻る').click()
        browser.find_element(By.PARTIAL_LINK_TEXT, 'example.test').click()
        self.assertIn(run, browser.find_element(By.TAG_NAME, 'body').text)
        self.assertNotIn(other, browser.find_element(By.TAG_NAME, 'body').text)
        browser.find_element(By.LINK_TEXT, 'トップに戻る').click()
        browser.find_element(By.LINK_TEXT, '日別索引').click()
        browser.find_element(By.LINK_TEXT, day).click()
        self.assertEqual(browser.find_element(By.LINK_TEXT, 'トップに戻る').get_attribute('href'),
                         (output / 'reports/index.html').as_uri())
        self.assertIn(prior, browser.find_element(By.TAG_NAME, 'body').text)
        browser.find_element(By.PARTIAL_LINK_TEXT, run).click()
        self.assertEqual(browser.find_element(By.LINK_TEXT, 'トップに戻る').get_attribute('href'),
                         (output / 'reports/index.html').as_uri())
        self.assertIn('partial', browser.find_element(By.TAG_NAME, 'body').text)
        navigation = browser.find_element(By.CSS_SELECTOR, '.rule-nav')
        self.assertIn('DNS-001', navigation.text)
        self.assertIn('残存CNAME', navigation.text)
        self.assertLess(navigation.location['y'], browser.find_element(By.TAG_NAME, 'h2').location['y'])
        rule_headings = browser.find_elements(By.CSS_SELECTOR, 'h3[id^="rule-"]')
        self.assertTrue(rule_headings)
        for heading in rule_headings:
            self.assertEqual(heading.find_element(By.CSS_SELECTOR, 'a.back-to-top').get_attribute('href'),
                             (output / f'reports/runs/{run}.html').as_uri() + '#page-top')
        rule_headings[0].find_element(By.CSS_SELECTOR, 'a.back-to-top').click()
        self.assertTrue(browser.current_url.endswith('#page-top'))
        section = browser.find_element(By.CSS_SELECTOR, '[data-filter]')
        self.assertEqual(len(section.find_elements(By.TAG_NAME, 'th')), 3)
        self.assertNotIn(old.host, section.text)
        self.assertIn('<b>fixture</b>', section.text)
        self.assertIn('不明', section.find_element(By.TAG_NAME, 'tbody').text)
        host = section.find_element(By.CSS_SELECTOR, '[aria-label="ホスト名"]')
        host.send_keys(' API ')
        select = Select(section.find_element(By.TAG_NAME, 'select'))
        select.select_by_visible_text('対象外')
        count = section.find_element(By.TAG_NAME, 'output')
        self.assertEqual(count.text, '1 / 2')
        self.assertIn(a.host, section.find_element(By.TAG_NAME, 'tbody').text)
        host.send_keys('missing')
        self.assertEqual(count.text, '0 / 2')
        self.assertIn('一致する行はありません', section.text)
        section.find_element(By.TAG_NAME, 'button').click()
        self.assertEqual(count.text, '2 / 2')
        self.assertIn('判定記録なし', browser.find_element(By.CSS_SELECTOR, '#rule-TLS-001 + .rule-note + section').text)
        self.assertIn('dnsx', browser.find_element(By.CSS_SELECTOR, '#rule-DNS-001 + .rule-note').text)
        self.assertIn('NXDOMAIN', browser.find_element(By.CSS_SELECTOR, '#rule-DNS-001 + .rule-note').text)
        self.assertIn('404単独では確定しません',
                      browser.find_element(By.CSS_SELECTOR, '#rule-TAKEOVER-001 + .rule-note').text)
        self.assertIn('30日以内',
                      browser.find_element(By.CSS_SELECTOR, '#rule-TLS-001 + .rule-note').text)
        dns_section = browser.find_element(By.CSS_SELECTOR, '#rule-DNS-001 + .rule-note + section')
        self.assertNotIn('起点ドメイン', browser.find_element(By.TAG_NAME, 'body').text)
        self.assertIn('example.test', dns_section.find_element(By.TAG_NAME, 'tbody').text)
        self.assertIn('192.0.2.1', dns_section.find_element(By.TAG_NAME, 'tbody').text)
        self.assertIn('edge.example.test', dns_section.find_element(By.TAG_NAME, 'tbody').text)
        self.assertIn('記録なし', dns_section.find_element(By.TAG_NAME, 'tbody').text)
        rule = browser.find_element(By.CSS_SELECTOR, '#rule-WEB-001 + .rule-note + section')
        self.assertIn('unknown', rule.text)
        self.assertIn('Webタイトル', rule.text)
        self.assertIn('欠測', rule.find_element(By.TAG_NAME, 'tbody').text)
        self.assertIn('unknown を安全な状態とは扱いません', browser.find_element(By.TAG_NAME, 'body').text)
        rule.find_element(By.CSS_SELECTOR, '[aria-label="理由"]').send_keys('該当なし')
        self.assertEqual(rule.find_element(By.TAG_NAME, 'output').text, '0 / 1')
        self.assertEqual(count.text, '2 / 2')
        rule.find_element(By.TAG_NAME, 'button').click()
        rule.find_element(By.LINK_TEXT, f'証拠 {a.id}').click()
        self.assertTrue(browser.current_url.endswith(f'{run}.html#observation-{a.id}'))
        rule.find_element(By.LINK_TEXT, f'証拠 {old.id}').click()
        self.assertTrue(browser.current_url.endswith(f'{prior}.html#observation-{old.id}'))
        self.assertIn(old.host, browser.find_element(By.ID, f'observation-{old.id}').text)
        browser.execute_cdp_cmd('Emulation.setScriptExecutionDisabled', {'value': True})
        browser.get((output / f'reports/runs/{run}.html').as_uri())
        self.assertIn(a.host, browser.find_element(By.TAG_NAME, 'tbody').text)
        browser.find_element(By.LINK_TEXT, f'証拠 {old.id}').click()
        self.assertTrue(browser.current_url.endswith(f'{prior}.html#observation-{old.id}'))
