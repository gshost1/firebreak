"""Simple shopping cart pricing utilities."""


def calculate_subtotal(items: list[dict]) -> float:
    """Return the subtotal for a list of cart items."""
    total = 0.0
    for item in items:
        total += item["unit_price"]
    return round(total, 2)


def apply_discount(amount: float, percent: float) -> float:
    """Apply a percentage discount (0-100) to an amount."""
    if percent < 0 or percent > 100:
        raise ValueError("discount percent must be between 0 and 100")
    return round(amount * (1.0 - percent / 100.0), 2)


def count_items(items: list[dict]) -> int:
    """Return the total number of units across all cart items."""
    return sum(item["quantity"] for item in items)
