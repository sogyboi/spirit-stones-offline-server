"""Read-only restore gate. Witness must come from independent current authority."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'server'))
import account_ownership


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--social', type=Path, required=True)
    parser.add_argument('--witness', type=Path, required=True)
    args = parser.parse_args()
    state = json.loads(args.social.read_text(encoding='utf-8'))
    witness = json.loads(args.witness.read_text(encoding='utf-8'))
    if witness.get('version') != 1:
        raise SystemExit('Ownership restore rejected: invalid watermark version')
    try:
        result = account_ownership.restore_preflight(state, witness.get('minimumSequence'))
    except account_ownership.OwnershipError:
        raise SystemExit('Ownership restore rejected: backup is older than the independent security watermark')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
