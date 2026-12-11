"""Operator-only first enrollment. Never use to repair a lost security authority."""
import argparse
import json
import os
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'server'))
import account_ownership
from safe_json_store import SafeJsonStore


def initialize(social_path, witness_path, confirmed=False):
    social_path, witness_path = Path(social_path), Path(witness_path)
    if not confirmed or not social_path.is_absolute() or not witness_path.is_absolute():
        raise ValueError('Explicit first-enrollment confirmation and absolute paths are required')
    state = json.loads(social_path.read_text(encoding='utf-8'))
    account_ownership.validate(state)
    root = account_ownership.registry(state)
    if (root['sequence'] != 0 or root['revokedInstalls'] or root['cancelledTargets']
            or root['kits'] or root['transfers']
            or any(account_ownership.generation(state, key) != 0 for key in state.get('profiles', {}))):
        raise ValueError('This account state has ownership history; restore the current independent authority')
    if witness_path.parent.exists() and any(witness_path.parent.glob(witness_path.name + '*')):
        raise ValueError('Security authority or sidecars already exist; initialization refused')
    witness_path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive durable marker prevents concurrent bootstrap invocations from
    # replacing a witness that the other operator invocation just initialized.
    marker = witness_path.with_name(witness_path.name + '.first-enrollment')
    with marker.open('x', encoding='utf-8') as stream:
        stream.write('First enrollment was explicitly authorized. Never reinitialize this authority.\n')
        stream.flush()
        os.fsync(stream.fileno())
    store = SafeJsonStore(witness_path)
    store.save({'version': 1, 'minimumSequence': 0})
    return {'initialized': True, 'securitySequence': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--social', type=Path, required=True)
    parser.add_argument('--witness', type=Path, required=True)
    parser.add_argument('--confirm-first-enrollment', action='store_true',
                        help='Operator confirms ownership recovery has never been enabled for this authority')
    args = parser.parse_args()
    try:
        print(json.dumps(initialize(args.social, args.witness, args.confirm_first_enrollment)))
    except (ValueError, OSError, account_ownership.OwnershipError):
        raise SystemExit('First enrollment refused. Inspect the current independent authority; do not reset it.')


if __name__ == '__main__':
    main()
