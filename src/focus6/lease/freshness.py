"""Verifier-selected action freshness (§5.5)."""
from ..core.patterns import matches

class FreshnessPolicy:
    def __init__(self, rules):
        self.rules = dict(rules)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0 for v in self.rules.values()):
            raise ValueError('invalid freshness')
    def max_age(self, action):
        ages = [v for p, v in self.rules.items() if matches(p, action)]
        if not ages:
            raise ValueError('no freshness policy for action')
        return min(ages)
