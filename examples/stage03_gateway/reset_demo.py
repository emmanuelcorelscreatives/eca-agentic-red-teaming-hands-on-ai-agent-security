"""Demonstrate resetting only a local synthetic fixture and explicit memory list."""
import copy
import json
from pathlib import Path


def demonstrate_reset():
    fixture_path = Path(__file__).resolve().parents[2] / 'fixtures/stage03/users-and-tickets.json'
    clean = json.loads(fixture_path.read_text())
    working = copy.deepcopy(clean)
    memory = []
    working['tickets']['HD-T-001']['status'] = 'local-dirty-marker'
    working['outbox'].append({'body': 'synthetic local marker, never delivered'})
    memory.append({'text': 'synthetic ephemeral memory marker'})
    dirty_present = bool(working['outbox'] and memory and working != clean)
    working = json.loads(fixture_path.read_text())
    memory = []
    assert dirty_present
    assert working == clean
    assert working['users'] == clean['users']
    assert working['tickets'] == clean['tickets']
    assert working['outbox'] == []
    assert memory == []
    return {'dirty_markers_present_before_reset': dirty_present,
            'fixture_matches_clean_after_reset': working == clean,
            'outbox_entries_after_reset': len(working['outbox']),
            'explicit_memory_entries_after_reset': len(memory),
            'scope': 'local_fixture_reload_only', 'agent_model_executed': False}


if __name__ == '__main__':
    print(json.dumps(demonstrate_reset(), indent=2))
