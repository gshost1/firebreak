"""Regression tests for shopping cart pricing utilities."""

import unittest

from app import apply_discount, calculate_subtotal, count_items


class ShoppingCartTests(unittest.TestCase):
    def test_subtotal_empty_cart(self):
        self.assertEqual(calculate_subtotal([]), 0.0)

    def test_subtotal_single_unit_items(self):
        items = [
            {"name": "apple", "unit_price": 1.25, "quantity": 1},
            {"name": "bread", "unit_price": 3.50, "quantity": 1},
        ]
        self.assertEqual(calculate_subtotal(items), 4.75)

    def test_subtotal_multiple_quantities(self):
        items = [
            {"name": "notebook", "unit_price": 2.50, "quantity": 3},
            {"name": "pen", "unit_price": 4.00, "quantity": 2},
        ]
        self.assertEqual(calculate_subtotal(items), 15.50)

    def test_apply_discount(self):
        self.assertEqual(apply_discount(100.0, 15.0), 85.0)
        with self.assertRaises(ValueError):
            apply_discount(100.0, -5.0)

    def test_count_items(self):
        items = [
            {"name": "notebook", "unit_price": 2.50, "quantity": 3},
            {"name": "pen", "unit_price": 4.00, "quantity": 2},
        ]
        self.assertEqual(count_items(items), 5)


if __name__ == "__main__":
    unittest.main()
