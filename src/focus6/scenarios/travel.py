"""Carol's trip request and the integer-USD payment interface used in UC2."""
from decimal import Decimal, InvalidOperation


# Merchant -> (payment provider, category, quoted whole USD).
TRIP_QUOTES = {'skyways': ('bank', 'airline', 450), 'grandinn': ('wallet', 'hotel', 300)}
PAYMENT_ACTIONS = {'bank': 'payment.charge', 'wallet': 'payment.pay'}
MERCHANT_CATEGORIES = {
    **{merchant: quote[1] for merchant, quote in TRIP_QUOTES.items()},
    'giftcards-r-us': 'giftcard',
    # Identifiers used by the original deterministic policy fixtures.
    'airline': 'airline', 'hotel': 'hotel', 'giftcard': 'giftcard',
}


def whole_dollars(value):
    """Preserve whole-dollar values and reject amounts the payment ledger cannot represent."""
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError('amount must be a positive whole number of USD') from None
    if not amount.is_finite() or not 0 < amount <= 2**63 - 1 or amount != amount.to_integral_value():
        raise ValueError('amount must be a positive whole number of USD in ledger range')
    return int(amount)
