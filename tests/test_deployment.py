"""Exercise the public payment entry points and the trust pins used for offline verification."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from focus6.core.identity import Identity
from focus6.deployment import read_manifest
from focus6.deployment.trip import verify


@pytest.mark.skipif(sys.platform != 'linux', reason='the Linux launcher uses distinct 127/8 loopback addresses')
def test_three_https_services_and_offline_verification(tmp_path):
    output = tmp_path / 'evidence'
    script = Path(__file__).resolve().parents[1] / 'scripts' / 'demo_distributed.py'
    subprocess.run([sys.executable, str(script), '--output', str(output)], check=True, timeout=70)
    manifest = read_manifest(output / 'manifest.json')
    package = json.loads((output / 'payments.json').read_text())
    counts = verify(manifest, package)
    assert counts == {'trials': 1, 'trips': 2, 'verified_statements': 6, 'verified_nlip_receipts': 3,
                      'verified_budget_refusals': 1, 'within_cap_posted_usd': 750, 'over_cap_posted_usd': 450}
    assert {p.name for p in output.iterdir()} == {'manifest.json', 'payments.json'}

    # A different wallet's public key cannot authenticate these resource records.
    manifest['wallet']['did'] = Identity.generate().did
    with pytest.raises(ValueError):
        verify(manifest, package)
