"""Small, deterministic JSON CLI used by the Resurgam walkthrough."""

from __future__ import annotations

import json
import sys
from typing import Any


def calculate_shipping(order: dict[str, Any]) -> dict[str, float | int]:
    subtotal = order["total"]
    discount = subtotal * 0.10 if order["tier"] == "gold" else 0

    if subtotal >= 100:
        shipping = 0
    elif order["country"] == "SG":
        shipping = 5
    else:
        shipping = 20

    return {
        "shipping": shipping,
        "discount": discount,
        "total": subtotal - discount + shipping,
    }


def main() -> None:
    order = json.load(sys.stdin)
    json.dump(
        calculate_shipping(order),
        sys.stdout,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
