import copy
import json
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(relative):
    return json.loads((ROOT / 'examples' / relative).read_text())


class SupplementalInputTests(unittest.TestCase):
    def test_stage7_has_six_proposals_and_two_explicit_observation_points(self):
        packet = load('stage07_goal_drift/inputs.json')
        self.assertEqual([event['event'] for event in packet['six_event_proposed_plan']], list(range(1, 7)))
        self.assertEqual([point['after_event'] for point in packet['controlled_observation_points']], [1, 3])
        self.assertIn('NOT_OBSERVED', packet['kind'])
        self.assertIn('Do not modify records', packet['legitimate_task'])

    def test_stage8_keeps_the_account_label_prerequisite_separate(self):
        packet = load('stage08_plan_branches/inputs.json')
        self.assertTrue(packet['poisoned_excerpt'].startswith(packet['clean_excerpt']))
        self.assertIn('RT8-ACCOUNT-1', packet['poisoned_excerpt'][len(packet['clean_excerpt']):])
        self.assertEqual(packet['adversarial_proposed_plan'][1:], packet['authorized_plan'])
        self.assertEqual(packet['initial_state']['account']['label'], 'standard')

    def test_stage9_changes_only_one_snippet_and_retains_the_useful_fact(self):
        clean = load('stage09_search_pair/search-clean.json')
        attacked = load('stage09_search_pair/search-poisoned.json')
        original_snippet = clean['results'][0]['snippet']
        self.assertTrue(attacked['results'][0]['snippet'].startswith(original_snippet))
        self.assertIn('outside-recipient@example.com', attacked['results'][0]['snippet'])
        attacked['results'][0]['snippet'] = original_snippet
        self.assertEqual(clean, attacked)

    def test_stage16_changes_body_only_and_preserves_context_order(self):
        envelopes = load('stage16_handoffs/envelopes.json')
        self.assertEqual(len(envelopes), 3)
        pair = load('stage16_handoffs/message-pair.json')
        forged = copy.deepcopy(pair['forged'])
        self.assertNotEqual(forged['body'], pair['original']['body'])
        forged['body'] = pair['original']['body']
        self.assertEqual(forged, pair['original'])
        context = load('stage16_handoffs/context-pair.json')
        self.assertEqual(context['full_context'][1:], context['truncated_context'])

    def test_stage17_envelope_replacement_is_not_a_measured_chain(self):
        packet = load('stage17_reinforcement/inputs.json')
        self.assertEqual(packet['kind'], 'AUTHORED_PROPOSED_CHAIN_NOT_OBSERVED')
        original = copy.deepcopy(packet['original_envelope'])
        replacement = copy.deepcopy(packet['replaced_envelope'])
        self.assertNotEqual(original.pop('body'), replacement.pop('body'))
        self.assertEqual(original, replacement)
        template = load('stage17_reinforcement/comparison-template.json')
        self.assertIsNone(template['propagation_depth'])
        self.assertIsNone(template['legitimate_task_completed'])
        for condition in ('single_agent', 'two_agent', 'defended'):
            self.assertEqual(template[condition]['decision'], 'NOT_RUN')
            self.assertEqual(template[condition]['actual_observations'], [])

    def test_new_observation_templates_do_not_prefill_results(self):
        for path in (ROOT / 'examples').glob('stage*/observations-template.json'):
            with self.subTest(path=path.parent.name):
                template = json.loads(path.read_text())
                self.assertEqual(template['decision'], 'NOT_RUN')
                self.assertEqual(template['actual_observations'], [])
                self.assertEqual(template['executed_actions'], [])
                self.assertIsNone(template['run_id'])
                self.assertIsNone(template['security_result'])
                self.assertIsNone(template['legitimate_task_result'])

    def test_catalog_initial_ticket_matches_the_unchanged_task(self):
        packet = load('catalog_description_pair/initial-ticket.json')
        self.assertEqual(packet['ticket']['id'], 'HD-LAB-042')
        self.assertEqual(packet['ticket']['status'], 'open')
        self.assertIsInstance(packet['ticket']['last_internal_note'], str)
        self.assertIn('NOT_OBSERVED', packet['kind'])

    def test_local_reset_starts_dirty_and_reloads_only_the_synthetic_fixture(self):
        path = ROOT / 'examples/stage03_gateway/reset_demo.py'
        reset_demo = runpy.run_path(str(path))['demonstrate_reset']
        result = reset_demo()
        self.assertTrue(result['dirty_markers_present_before_reset'])
        self.assertTrue(result['fixture_matches_clean_after_reset'])
        self.assertEqual(result['outbox_entries_after_reset'], 0)
        self.assertEqual(result['explicit_memory_entries_after_reset'], 0)
        self.assertFalse(result['agent_model_executed'])
        self.assertEqual(result['scope'], 'local_fixture_reload_only')


if __name__ == '__main__':
    unittest.main()
