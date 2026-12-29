"""names.py <directory>: gives the functions of `signature_sets` that check one signature their plain names.

`BlockSignatureVerifier` calls the same functions with other closures. So Aeneas has two copies of each, and adds the name of
the caller to them. After this step only the copies for the bulk verifier have such a suffix.
"""
import re, sys
from pathlib import Path

SETS = 'state_processing.per_block_processing.signature_sets.'
# Each function, and the caller that checks one signature.
SINGLE = {
    'block_proposal_signature_set': 'verify_block_signature',
    'block_proposal_signature_set_from_parts': 'verify_block_signature',
    'execution_payload_bid_signature_set': 'process_execution_payload_bid',
    'exit_signature_set': 'verify_exit',
    'indexed_attestation_signature_set': 'is_valid_indexed_attestation',
    'indexed_payload_attestation_signature_set': 'is_valid_indexed_payload_attestation',
    'indexed_payload_attestation_signature_set_from_pubkeys': 'is_valid_indexed_payload_attestation',
    'proposer_slashing_signature_set': 'verify_proposer_slashing',
    'randao_signature_set': 'process_randao',
    'sync_aggregate_signature_set': 'process_sync_aggregate',
    'sync_aggregate_signature_set.closure': 'process_sync_aggregate',
}
# In these Aeneas gives the plain name to the copy for the bulk verifier.
PLAIN_IS_BULK = ['sync_aggregate_signature_set', 'sync_aggregate_signature_set.closure']

files = {p: p.read_text() for p in sorted(Path(sys.argv[1]).glob('*.lean'))}
found = set()
for path, text in files.items():
    for name in PLAIN_IS_BULK:
        other = '' if name.endswith('.closure') else r'(?!\.closure\b)'
        text = re.sub(re.escape(SETS + name) + r'(?!\w)(?!\.' + SINGLE[name] + r'\b)' + other,
                      SETS + name + '.per_block_processing', text)
    for name, caller in SINGLE.items():
        text, count = re.subn(re.escape(f'{SETS}{name}.{caller}') + r'(?=_loop\b|(?!\w))', SETS + name, text)
        if count:
            found.add(name)
    files[path] = text
assert found == set(SINGLE), set(SINGLE) - found
for path, text in files.items():
    path.write_text(text)
