# encoding=utf-8
"""
Offline checks on the SPL inside every view of default/data/ui/views, the
Dashboard Studio JSON sources (*.json.template) included.

- The second argument of replace(), match() and mvfind() is a regular
  expression. `replace("$model_filter$", "*", "%")` reads like a wildcard swap
  and is a fatal search error on every run ("Error in 'where' command: Regex:
  quantifier does not follow a repeatable item"): a literal asterisk is `"\\*"`
  in SPL, `\\"\\\\*\\"` inside a Studio definition.
- The eight prompt injection searches of the governance overview filter on the
  application and model dropdowns as prompt_injection_detection does, in the
  base search, and never beside the macro that drops the very sourcetype they
  read. Until 1.9.2 they did both, so all eight panels failed.

    python3 -m unittest discover -s tools/tests -p 'test_view_spl.py' -v
"""

import io
import json
import os
import re
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_lab5_conf import VIEWS, view_data_sources  # noqa: E402

OVERVIEW = 'genai_governance_overview_studio'
SCORED = 'sourcetype="ai_cim:prompt_injection:ml_scoring"'
DROPDOWNS = 'gen_ai.app.name="$service_filter$" gen_ai.request.model="$model_filter$"'


def studio_queries(node):
    """Every string under a "query" key of a Studio definition, at any depth."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == 'query' and isinstance(value, str):
                yield value
            else:
                for query in studio_queries(value):
                    yield query
    elif isinstance(node, list):
        for value in node:
            for query in studio_queries(value):
                yield query


def view_queries(name):
    """Every search of one file of default/data/ui/views, as the SPL Splunk runs."""
    path = os.path.join(VIEWS, name)
    if name.endswith('.json.template'):
        with io.open(path, encoding='utf-8') as handle:
            return list(studio_queries(json.load(handle)))
    root = ET.parse(path).getroot()
    queries = [element.text for element in root.iter('query') if element.text]
    definition = root.find('definition')
    if definition is not None:
        queries.extend(studio_queries(json.loads(definition.text)))
    return queries


def regex_arguments(spl):
    """[(function, regex)] for each replace(), match() and mvfind() whose second
    argument is a quoted string. Quotes are honoured, so a parenthesis or a comma
    inside a string never ends an argument."""
    found = []
    for call in re.finditer(r'\b(replace|match|mvfind)\s*\(', spl):
        depth, argument, at = 0, 0, call.end()
        while at < len(spl):
            char = spl[at]
            if char == '"':
                literal = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S).match(spl, at)
                if not literal:
                    break
                if depth == 0 and argument == 1:
                    found.append((call.group(1), literal.group(1)))
                    break
                at = literal.end()
                continue
            if char == '(':
                depth += 1
            elif char == ')':
                if depth == 0:
                    break
                depth -= 1
            elif char == ',' and depth == 0:
                argument += 1
                if argument > 1:
                    break
            at += 1
    return found


def bare_quantifiers(spl):
    """The regex arguments with a quantifier that has nothing to repeat."""
    bad = []
    for function, regex in regex_arguments(spl):
        try:
            re.compile(regex)
        except re.error as error:
            # Any other complaint is Python's own (PCRE takes more syntax).
            if 'nothing to repeat' in str(error):
                bad.append('%s(..., "%s")' % (function, regex))
    return bad


class RegexArgumentTests(unittest.TestCase):
    def test_the_checker_tells_a_bare_asterisk_from_an_escaped_one(self):
        broken = '| where like(\'gen_ai.app.name\', replace("$service_filter$", "*", "%"))'
        self.assertEqual(bare_quantifiers(broken), ['replace(..., "*")'])
        self.assertEqual(bare_quantifiers(broken.replace('"*"', '"\\*"')), [])
        # A comma, a parenthesis or an escaped quote inside a string or a nested
        # call does not hide the second argument.
        self.assertEqual(bare_quantifiers('replace(coalesce(a, "(,\\""), "+x", "")'), ['replace(..., "+x")'])
        self.assertEqual(bare_quantifiers('match(x, "a|*b")'), ['match(..., "a|*b")'])
        # Not regular expressions: a wildcard comparison, and the other arguments.
        self.assertEqual(bare_quantifiers('search model="*" | eval a=replace("*", "x", "*")'), [])

    def test_no_view_passes_a_bare_quantifier_as_a_regex(self):
        names = sorted(n for n in os.listdir(VIEWS) if n.endswith(('.xml', '.json.template')))
        read = {name: view_queries(name) for name in names}
        for name in (OVERVIEW + '.xml', OVERVIEW + '.json.template', 'prompt_injection_detection.xml',
                     'tfidf_feedback_loop_model_comparison.xml'):
            self.assertTrue(read.get(name), '%s: no search was read' % name)
        # The one SimpleXML view above has regex arguments, so both formats are covered.
        self.assertTrue(any(regex_arguments(q) for q in read['tfidf_feedback_loop_model_comparison.xml']))
        bad = ['%s: %s' % (name, call) for name in names for query in read[name] for call in bare_quantifiers(query)]
        self.assertEqual(bad, [])


class PromptInjectionPanelTests(unittest.TestCase):
    """The eight ds_prompt_injection_* searches (TF-IDF Anomaly Detection tab)."""

    def setUp(self):
        self.view = {k: q for k, q in view_data_sources(OVERVIEW).items() if k.startswith('ds_prompt_injection_')}

    def test_dropdowns_filter_in_the_base_search_like_the_sibling_view(self):
        self.assertEqual(len(self.view), 8)
        self.assertIn(DROPDOWNS, view_data_sources('prompt_injection_detection')['ds_pi_base'])
        for name, query in self.view.items():
            self.assertTrue(query.startswith('index=gen_ai_log %s %s | ' % (SCORED, DROPDOWNS)), (name, query))

    def test_the_scored_sourcetype_is_not_excluded_again(self):
        """`exclude_scoring_sourcetypes` drops ai_cim:*:ml_scoring: beside it, each
        of these searches matches nothing and its tile reads a false 0."""
        for name, query in self.view.items():
            self.assertNotIn('exclude_scoring_sourcetypes', query, name)

    def test_the_json_source_holds_the_same_searches(self):
        with io.open(os.path.join(VIEWS, OVERVIEW + '.json.template'), encoding='utf-8') as handle:
            sources = json.load(handle)['dataSources']
        self.assertEqual({k: s['options']['query'] for k, s in sources.items()
                          if k.startswith('ds_prompt_injection_')}, self.view)


if __name__ == '__main__':
    unittest.main()
